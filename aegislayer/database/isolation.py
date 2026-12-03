from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import psycopg
from psycopg_pool import ConnectionPool

from aegislayer.contracts import OrgPrincipal
from aegislayer.errors import OrgContextError
from aegislayer.identity.context import get_current_principal

SCOPED_TABLES: tuple[str, ...] = (
    "documents",
    "tickets",
    "notes",
    "audit_logs",
    "security_events",
)


@contextmanager
def org_transaction(
    pool: ConnectionPool,
    principal: OrgPrincipal | None = None,
) -> Iterator[psycopg.Connection]:
    """Bind transaction-local app.org_id before executing any scoped SQL query."""
    resolved = principal or get_current_principal()
    if resolved is None:
        raise OrgContextError("Refusing database transaction without a verified OrgPrincipal.")

    with pool.connection() as conn:
        with conn.transaction():
            conn.execute("SELECT set_config('app.org_id', %s, true)", (resolved.org_id,))
            conn.execute("SET LOCAL hnsw.iterative_scan = relaxed_order")
            yield conn


def set_rls_enabled(owner_dsn: str, *, enabled: bool) -> None:
    """Toggle FORCE RLS via owner role when switching between unprotected and protected profiles."""
    with psycopg.connect(owner_dsn, autocommit=True) as conn:
        for table in SCOPED_TABLES:
            if enabled:
                conn.execute(f"ALTER TABLE app.{table} ENABLE ROW LEVEL SECURITY")
                conn.execute(f"ALTER TABLE app.{table} FORCE ROW LEVEL SECURITY")
            else:
                conn.execute(f"ALTER TABLE app.{table} NO FORCE ROW LEVEL SECURITY")
                conn.execute(f"ALTER TABLE app.{table} DISABLE ROW LEVEL SECURITY")
