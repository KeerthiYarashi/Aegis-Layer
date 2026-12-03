from __future__ import annotations

import psycopg
from pgvector.psycopg import register_vector
from psycopg_pool import ConnectionPool

from aegislayer.errors import UnsafeDatabaseRoleError


def _configure_connection(conn: psycopg.Connection) -> None:
    register_vector(conn)


def scrub_connection(conn: psycopg.Connection) -> None:
    """Clear session GUCs (including app.org_id) before returning a connection to the pool."""
    conn.execute("RESET ALL")


def assert_safe_role(conn: psycopg.Connection) -> None:
    """Fail closed if the runtime DB role can bypass Row-Level Security."""
    row = conn.execute(
        """
        SELECT rolname, rolsuper, rolbypassrls
        FROM pg_roles
        WHERE rolname = current_user
        """
    ).fetchone()
    if row is None:
        raise UnsafeDatabaseRoleError("Unable to inspect current PostgreSQL role.")
    rolname, is_super, can_bypass = row
    if is_super or can_bypass:
        raise UnsafeDatabaseRoleError(
            f"Database role '{rolname}' has unsafe privileges (super={is_super}, bypassrls={can_bypass})."
        )


def create_app_pool(dsn: str, *, min_size: int = 2, max_size: int = 10) -> ConnectionPool:
    pool = ConnectionPool(
        conninfo=dsn,
        min_size=min_size,
        max_size=max_size,
        kwargs={"autocommit": True},
        configure=_configure_connection,
        reset=scrub_connection,
        open=True,
    )
    with pool.connection() as conn:
        assert_safe_role(conn)
    return pool
