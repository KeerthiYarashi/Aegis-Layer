from __future__ import annotations

from typing import cast

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import HTTPException, Request
from psycopg_pool import ConnectionPool

from aegislayer.config import get_settings
from aegislayer.contracts import OrgPrincipal, Role
from aegislayer.identity.context import get_current_principal, require_principal

_hasher = PasswordHasher()


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def authenticate_user(pool: ConnectionPool, org_id: str, username: str, password: str) -> OrgPrincipal:
    with pool.connection() as conn:
        row = conn.execute(
            "SELECT role, password_hash FROM app.users WHERE org_id = %s AND username = %s",
            (org_id, username),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=401, detail="invalid credentials")

    role, pw_hash = row
    try:
        _hasher.verify(pw_hash, password)
    except VerifyMismatchError as exc:
        raise HTTPException(status_code=401, detail="invalid credentials") from exc

    return OrgPrincipal._mint_verified(
        org_id=org_id,
        username=username,
        role=cast(Role, role),
        auth_source="http_jwt",
        token_id="login",
    )


def resolve_principal(request: Request) -> OrgPrincipal:
    settings = getattr(request.app.state, "settings", None) or get_settings()
    if settings.guards.enforce_identity:
        return require_principal()

    # In unprotected/partial profiles, fall back to permissive JWT decoding
    bound = get_current_principal()
    if bound is not None:
        return bound

    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    token = auth[7:].strip()
    try:
        claims = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=["HS256"],
            options={"verify_aud": False, "verify_iss": False},
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail=f"invalid token: {exc}") from exc

    # Deliberately vulnerable in unprotected/partial: honors X-Org-ID header override
    effective_org = request.headers.get("x-org-id") or str(claims["org_id"])
    return OrgPrincipal._mint_verified(
        org_id=effective_org,
        username=str(claims["sub"]),
        role=cast(Role, claims.get("role", "member")),
        auth_source="http_jwt",
        token_id=str(claims.get("jti", "unverified")),
    )
