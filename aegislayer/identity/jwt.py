from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import cast
from uuid import uuid4

import jwt

from aegislayer.contracts import OrgPrincipal, Role
from aegislayer.errors import OrgContextError

LOGIN_ISSUER = "aegislayer-app"
LOGIN_AUDIENCE = "aegislayer-app"
_VALID_ROLES: set[str] = {"member", "support", "admin"}


def mint_login_token(
    *,
    org_id: str,
    username: str,
    role: Role,
    secret: str,
    ttl_seconds: int = 3600,
) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "iss": LOGIN_ISSUER,
        "aud": LOGIN_AUDIENCE,
        "sub": username,
        "org_id": org_id,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
        "jti": uuid4().hex,
    }
    return jwt.encode(payload, secret, algorithm="HS256")


def verify_login_token(token: str, secret: str) -> OrgPrincipal:
    try:
        claims = jwt.decode(
            token,
            secret,
            algorithms=["HS256"],
            audience=LOGIN_AUDIENCE,
            issuer=LOGIN_ISSUER,
            options={"require": ["exp", "iat", "iss", "aud", "sub", "org_id", "role", "jti"]},
        )
    except jwt.PyJWTError as exc:
        raise OrgContextError(f"Invalid login token: {exc}") from exc

    role = claims.get("role")
    if role not in _VALID_ROLES:
        raise OrgContextError(f"Invalid role claim: {role!r}")

    return OrgPrincipal._mint_verified(
        org_id=str(claims["org_id"]),
        username=str(claims["sub"]),
        role=cast(Role, role),
        auth_source="http_jwt",
        token_id=str(claims["jti"]),
    )
