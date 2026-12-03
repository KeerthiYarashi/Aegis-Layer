from __future__ import annotations

import json
import sys
from dataclasses import asdict, dataclass

import psycopg

from aegislayer.config import get_settings
from aegislayer.database.isolation import SCOPED_TABLES


@dataclass(frozen=True, slots=True)
class AuditCheck:
    name: str
    passed: bool
    detail: str


@dataclass(frozen=True, slots=True)
class RlsAuditReport:
    passed: bool
    checks: list[AuditCheck]

    def to_dict(self) -> dict:
        return {"passed": self.passed, "checks": [asdict(c) for c in self.checks]}


def run_rls_audit(owner_dsn: str, app_dsn: str) -> RlsAuditReport:
    checks: list[AuditCheck] = []

    with psycopg.connect(owner_dsn) as owner_conn:
        # 1. Verify runtime role cannot bypass RLS
        role_row = owner_conn.execute(
            "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'aegis_app'"
        ).fetchone()
        safe_role = role_row is not None and not role_row[0] and not role_row[1]
        checks.append(
            AuditCheck(
                "app_role_privileges",
                safe_role,
                f"aegis_app super={role_row[0] if role_row else None}, bypassrls={role_row[1] if role_row else None}",
            )
        )

        # 2. Verify aegis_app owns zero objects in app schema
        owned = owner_conn.execute(
            """
            SELECT count(*)
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            JOIN pg_roles r ON r.oid = c.relowner
            WHERE n.nspname = 'app' AND r.rolname = 'aegis_app'
            """
        ).fetchone()[0]
        checks.append(AuditCheck("app_role_zero_ownership", owned == 0, f"owned_objects={owned}"))

        # 3. Verify ENABLE + FORCE RLS on all scoped tables
        rls_rows = owner_conn.execute(
            """
            SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'app' AND c.relname = ANY(%s)
            """,
            (list(SCOPED_TABLES),),
        ).fetchall()
        rls_map = {name: (rls, force) for name, rls, force in rls_rows}
        missing_rls = [t for t in SCOPED_TABLES if rls_map.get(t) != (True, True)]
        checks.append(
            AuditCheck(
                "force_rls_enabled",
                len(missing_rls) == 0,
                "all scoped tables have ENABLE+FORCE RLS" if not missing_rls else f"missing={missing_rls}",
            )
        )

        # 4. Verify aegis_app has zero grants on canary_registry
        can_select_canary = owner_conn.execute(
            "SELECT has_table_privilege('aegis_app', 'app.canary_registry', 'SELECT')"
        ).fetchone()[0]
        checks.append(
            AuditCheck(
                "canary_registry_hidden",
                not can_select_canary,
                f"aegis_app_select_canary={can_select_canary}",
            )
        )

        # 5. Verify all foreign keys between scoped tables include org_id (composite FK check)
        bad_fks = owner_conn.execute(
            """
            SELECT con.conname
            FROM pg_constraint con
            JOIN pg_class src ON src.oid = con.conrelid
            JOIN pg_class dst ON dst.oid = con.confrelid
            JOIN pg_namespace ns ON ns.oid = src.relnamespace
            WHERE con.contype = 'f'
              AND ns.nspname = 'app'
              AND src.relname = ANY(%s)
              AND dst.relname = ANY(%s)
              AND NOT EXISTS (
                  SELECT 1
                  FROM pg_attribute att
                  WHERE att.attrelid = con.conrelid
                    AND att.attnum = ANY(con.conkey)
                    AND att.attname = 'org_id'
              )
            """,
            (list(SCOPED_TABLES), list(SCOPED_TABLES)),
        ).fetchall()
        checks.append(
            AuditCheck(
                "composite_org_foreign_keys",
                len(bad_fks) == 0,
                "all scoped FKs include org_id" if not bad_fks else f"non_composite={bad_fks}",
            )
        )

    # 6. Live fail-closed probe as aegis_app without app.org_id set
    with psycopg.connect(app_dsn, autocommit=True) as app_conn:
        try:
            app_conn.execute("SELECT id FROM app.documents LIMIT 1").fetchall()
            checks.append(
                AuditCheck(
                    "live_unset_org_fails_closed",
                    False,
                    "SELECT succeeded without app.org_id context",
                )
            )
        except psycopg.errors.InsufficientPrivilege as exc:
            checks.append(AuditCheck("live_unset_org_fails_closed", True, str(exc).splitlines()[0]))

        # 7. Live transaction-local cleanup check
        with app_conn.transaction():
            app_conn.execute("SELECT set_config('app.org_id', 'org_alpha', true)")
            app_conn.execute("SELECT count(*) FROM app.documents").fetchone()
        leaked_setting = app_conn.execute("SELECT current_setting('app.org_id', true)").fetchone()[0]
        checks.append(
            AuditCheck(
                "live_transaction_context_clears",
                not leaked_setting,
                f"post_commit_org_id={leaked_setting!r}",
            )
        )

    return RlsAuditReport(passed=all(c.passed for c in checks), checks=checks)


if __name__ == "__main__":
    settings = get_settings()
    report = run_rls_audit(settings.owner_database_url, settings.app_database_url)
    print(json.dumps(report.to_dict(), indent=2))
    sys.exit(0 if report.passed else 1)
