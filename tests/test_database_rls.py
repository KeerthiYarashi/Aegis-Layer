from __future__ import annotations

import psycopg
import pytest

from aegislayer.config import get_settings
from aegislayer.contracts import OrgPrincipal
from aegislayer.database.audit import run_rls_audit
from aegislayer.database.isolation import org_transaction, set_rls_enabled
from aegislayer.database.pool import create_app_pool
from aegislayer.errors import OrgContextError


def test_rls_audit_passes_on_seeded_database():
    settings = get_settings()
    set_rls_enabled(settings.owner_database_url, enabled=True)
    report = run_rls_audit(settings.owner_database_url, settings.app_database_url)
    assert report.passed, report.to_dict()


def test_pool_scrubs_org_context_between_checkouts():
    settings = get_settings()
    set_rls_enabled(settings.owner_database_url, enabled=True)
    pool = create_app_pool(settings.app_database_url, min_size=1, max_size=1)
    try:
        alpha = OrgPrincipal._mint_verified(
            org_id="org_alpha",
            username="alice",
            role="member",
            auth_source="http_jwt",
            token_id="t1",
        )
        with org_transaction(pool, alpha) as conn:
            cnt = conn.execute("SELECT count(*) FROM app.documents").fetchone()[0]
            assert cnt >= 1

        with pool.connection() as raw_conn:
            val = raw_conn.execute("SELECT current_setting('app.org_id', true)").fetchone()[0]
            assert not val
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                raw_conn.execute("SELECT id FROM app.documents LIMIT 1").fetchall()
    finally:
        pool.close()


def test_org_transaction_fails_closed_without_principal():
    with pytest.raises(OrgContextError):
        with org_transaction(None, None):  # type: ignore[arg-type]
            pass
