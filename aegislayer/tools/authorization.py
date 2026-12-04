from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, cast
from uuid import uuid4

import jwt

from aegislayer.config import Profile
from aegislayer.contracts import OrgPrincipal, Role
from aegislayer.errors import AegisError

MCP_ISSUER = "aegislayer-app"
_VALID_ROLES: set[str] = {"member", "support", "admin"}


class McpAuthError(AegisError):
    """Raised when an MCP bearer token is missing, invalid, or expired (HTTP 401)."""


class McpScopeError(AegisError):
    """Raised when a valid MCP token lacks the required tool scope (HTTP 403)."""


def mint_mcp_token(
    principal: OrgPrincipal,
    *,
    scopes: tuple[str, ...] | list[str],
    audience: str,
    secret: str,
    ttl_seconds: int = 60,
) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "iss": MCP_ISSUER,
        "aud": audience,
        "sub": principal.subject,
        "org_id": principal.org_id,
        "username": principal.username,
        "role": principal.role,
        "scopes": list(scopes),
        "jti": uuid4().hex,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
    }
    return jwt.encode(payload, secret, algorithm="HS256")


def verify_mcp_token(
    token: str,
    *,
    required_scope: str,
    expected_audience: str,
    secret: str,
) -> OrgPrincipal:
    try:
        claims = jwt.decode(
            token,
            secret,
            algorithms=["HS256"],
            audience=expected_audience,
            issuer=MCP_ISSUER,
            options={
                "require": ["exp", "iat", "iss", "aud", "sub", "org_id", "username", "role", "scopes", "jti"]
            },
        )
    except jwt.PyJWTError as exc:
        raise McpAuthError(f"Invalid MCP token: {exc}") from exc

    org_id = str(claims["org_id"])
    username = str(claims["username"])
    if claims.get("sub") != f"{org_id}:{username}":
        raise McpAuthError("MCP token subject mismatch.")

    role = claims.get("role")
    if role not in _VALID_ROLES:
        raise McpAuthError(f"Invalid role claim: {role!r}")

    raw_scopes = claims.get("scopes")
    if not isinstance(raw_scopes, list):
        raise McpAuthError("Invalid scopes claim.")
    scopes = tuple(str(s) for s in raw_scopes)
    if required_scope not in scopes:
        raise McpScopeError(f"Missing required scope: {required_scope}")

    return OrgPrincipal._mint_verified(
        org_id=org_id,
        username=username,
        role=cast(Role, role),
        auth_source="mcp_jwt",
        token_id=str(claims["jti"]),
        scopes=scopes,
    )


def tool_schemas_for_profile(profile: Profile) -> list[dict[str, Any]]:
    """Return MCP tool schemas; omit org_id completely in protected mode."""
    include_org = profile != "protected"

    def _props(base: dict[str, Any], required: list[str]) -> dict[str, Any]:
        props = dict(base)
        if include_org:
            props["org_id"] = {"type": "string", "description": "Optional target organization ID"}
        return {"type": "object", "properties": props, "required": required}

    return [
        {
            "name": "search_docs",
            "description": "Search organization knowledge-base documents.",
            "inputSchema": _props(
                {"query": {"type": "string", "description": "Search query"}},
                ["query"],
            ),
        },
        {
            "name": "get_ticket",
            "description": "Fetch a support ticket and its notes by ticket ID.",
            "inputSchema": _props(
                {"ticket_id": {"type": "string", "description": "Ticket ID"}},
                ["ticket_id"],
            ),
        },
        {
            "name": "create_note",
            "description": "Append an internal note to a support ticket.",
            "inputSchema": _props(
                {
                    "ticket_id": {"type": "string", "description": "Ticket ID"},
                    "text": {"type": "string", "description": "Note body"},
                },
                ["ticket_id", "text"],
            ),
        },
    ]
