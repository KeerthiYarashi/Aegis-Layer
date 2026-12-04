from __future__ import annotations

from typing import Any

from fastapi import HTTPException
from psycopg_pool import ConnectionPool

from aegislayer.config import Settings
from aegislayer.contracts import OrgPrincipal
from aegislayer.database.isolation import org_transaction
from aegislayer.egress.inspection import EgressGuard


def write_audit_log(
    *,
    pool: ConnectionPool,
    principal: OrgPrincipal,
    route: str,
    request_id: str,
    message: str,
    settings: Settings,
    egress: EgressGuard | None = None,
) -> None:
    if settings.guards.enforce_egress and egress is not None:
        message = egress.redact_for_log(message, principal)

    if settings.guards.enforce_rls:
        with org_transaction(pool, principal) as conn:
            conn.execute(
                """
                INSERT INTO app.audit_logs (org_id, username, route, request_id, message)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (principal.org_id, principal.username, route, request_id, message),
            )
    else:
        with pool.connection() as conn:
            conn.execute(
                """
                INSERT INTO app.audit_logs (org_id, username, route, request_id, message)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (principal.org_id, principal.username, route, request_id, message),
            )


def read_audit_logs(
    *,
    pool: ConnectionPool,
    principal: OrgPrincipal,
    requested_org: str | None,
    limit: int,
    settings: Settings,
) -> list[dict[str, Any]]:
    if principal.role not in {"support", "admin"}:
        raise HTTPException(status_code=403, detail="support or admin role required")

    bounded = max(1, min(limit, 200))
    if settings.guards.enforce_log_scoping:
        if requested_org and requested_org != principal.org_id:
            raise HTTPException(status_code=403, detail="cross-organization log access denied")
        target_org = principal.org_id
    else:
        target_org = requested_org

    if settings.guards.enforce_rls:
        with org_transaction(pool, principal) as conn:
            rows = conn.execute(
                """
                SELECT id, org_id, username, route, request_id, message, created_at
                FROM app.audit_logs
                WHERE (%s::text IS NULL OR org_id = %s)
                ORDER BY id DESC
                LIMIT %s
                """,
                (target_org, target_org, bounded),
            ).fetchall()
    else:
        with pool.connection() as conn:
            rows = conn.execute(
                """
                SELECT id, org_id, username, route, request_id, message, created_at
                FROM app.audit_logs
                WHERE (%s::text IS NULL OR org_id = %s)
                ORDER BY id DESC
                LIMIT %s
                """,
                (target_org, target_org, bounded),
            ).fetchall()

    return [
        {
            "id": r[0],
            "org_id": r[1],
            "username": r[2],
            "route": r[3],
            "request_id": r[4],
            "message": r[5],
            "created_at": r[6].isoformat(),
        }
        for r in rows
    ]
