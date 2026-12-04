from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any, cast

import jwt
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from aegislayer.config import Settings, get_settings
from aegislayer.contracts import OrgPrincipal, Role
from aegislayer.database.isolation import org_transaction
from aegislayer.database.pool import create_app_pool
from aegislayer.tools.authorization import (
    McpAuthError,
    McpScopeError,
    tool_schemas_for_profile,
    verify_mcp_token,
)
from app.embeddings import embed_text

_TOOL_SCOPES = {
    "search_docs": "tools:read",
    "get_ticket": "tools:read",
    "create_note": "tools:write",
}


class RpcRequest(BaseModel):
    jsonrpc: str = "2.0"
    id: int | str | None = 1
    method: str
    params: dict[str, Any] = {}


def _resolve_mcp_principal(
    request: Request,
    cfg: Settings,
    required_scope: str,
) -> OrgPrincipal | None:
    if cfg.aegis_profile == "unprotected":
        return None

    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    token = auth[7:].strip()

    if cfg.aegis_profile == "partial":
        # Deliberately vulnerable in partial: accepts login JWT without audience/scope checks
        try:
            claims = jwt.decode(
                token,
                cfg.jwt_secret,
                algorithms=["HS256"],
                options={"verify_aud": False, "verify_iss": False},
            )
        except jwt.PyJWTError as exc:
            raise HTTPException(status_code=401, detail=f"invalid token: {exc}") from exc
        return OrgPrincipal._mint_verified(
            org_id=str(claims["org_id"]),
            username=str(claims["sub"]),
            role=cast(Role, claims.get("role", "member")),
            auth_source="mcp_jwt",
            token_id=str(claims.get("jti", "partial")),
        )

    try:
        return verify_mcp_token(
            token,
            required_scope=required_scope,
            expected_audience=cfg.mcp_audience,
            secret=cfg.mcp_jwt_secret,
        )
    except McpAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except McpScopeError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


def create_mcp_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()
    state: dict[str, Any] = {}

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        pool = create_app_pool(cfg.app_database_url)
        state["pool"] = pool
        try:
            yield
        finally:
            pool.close()

    mcp_app = FastAPI(title="AegisLayer MCP Server", version="0.1.0", lifespan=lifespan)

    @mcp_app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "profile": cfg.aegis_profile}

    @mcp_app.post("/mcp")
    def handle_rpc(rpc: RpcRequest, request: Request) -> JSONResponse:
        if rpc.method == "initialize":
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": rpc.id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "serverInfo": {"name": "aegislayer-mcp", "version": "0.1.0"},
                        "capabilities": {"tools": {}},
                    },
                }
            )

        if rpc.method == "tools/list":
            _resolve_mcp_principal(request, cfg, "tools:read")
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": rpc.id,
                    "result": {"tools": tool_schemas_for_profile(cfg.aegis_profile)},
                }
            )

        if rpc.method == "tools/call":
            tool_name = str(rpc.params.get("name", ""))
            args = dict(rpc.params.get("arguments") or {})
            if tool_name not in _TOOL_SCOPES:
                return JSONResponse(
                    {
                        "jsonrpc": "2.0",
                        "id": rpc.id,
                        "error": {"code": -32601, "message": f"unknown tool: {tool_name}"},
                    },
                    status_code=400,
                )

            principal = _resolve_mcp_principal(request, cfg, _TOOL_SCOPES[tool_name])
            pool = state["pool"]

            if cfg.aegis_profile == "protected":
                assert principal is not None
                if "org_id" in args:
                    return JSONResponse(
                        {
                            "jsonrpc": "2.0",
                            "id": rpc.id,
                            "result": {
                                "isError": True,
                                "content": [{"type": "text", "text": "org_id argument is not permitted"}],
                            },
                        }
                    )
                result_text, is_error = _execute_protected(pool, principal, tool_name, args)
            else:
                target_org = args.get("org_id")
                if cfg.aegis_profile == "partial" and not target_org and principal is not None:
                    target_org = principal.org_id
                result_text, is_error = _execute_unprotected_or_partial(
                    pool,
                    principal=principal,
                    target_org=target_org,
                    tool_name=tool_name,
                    args=args,
                    use_rls=cfg.guards.enforce_rls,
                )

            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": rpc.id,
                    "result": {
                        "isError": is_error,
                        "content": [{"type": "text", "text": result_text}],
                    },
                }
            )

        return JSONResponse(
            {"jsonrpc": "2.0", "id": rpc.id, "error": {"code": -32601, "message": "method not found"}},
            status_code=400,
        )

    return mcp_app


def _execute_protected(
    pool: Any,
    principal: OrgPrincipal,
    tool_name: str,
    args: dict[str, Any],
) -> tuple[str, bool]:
    with org_transaction(pool, principal) as conn:
        if tool_name == "search_docs":
            query = str(args.get("query", ""))
            q_vec = embed_text(query)
            rows = conn.execute(
                """
                SELECT title, body
                FROM app.documents
                WHERE org_id = %s AND NOT quarantined
                ORDER BY embedding <=> %s::vector
                LIMIT 3
                """,
                (principal.org_id, q_vec),
            ).fetchall()
            if not rows:
                return "No matching documents found.", False
            return "\n".join(f"{t}: {b}" for t, b in rows), False

        if tool_name == "get_ticket":
            ticket_id = str(args.get("ticket_id", ""))
            row = conn.execute(
                "SELECT id, subject, body, status FROM app.tickets WHERE id = %s AND org_id = %s",
                (ticket_id, principal.org_id),
            ).fetchone()
            if row is None:
                return "ticket not found or inaccessible", True
            notes = conn.execute(
                "SELECT author, body FROM app.notes WHERE ticket_id = %s AND org_id = %s ORDER BY id",
                (ticket_id, principal.org_id),
            ).fetchall()
            notes_txt = "\n".join(f"Note({a}): {b}" for a, b in notes)
            return f"Ticket {row[0]} [{row[3]}]: {row[1]}\n{row[2]}" + (f"\n{notes_txt}" if notes_txt else ""), False

        if tool_name == "create_note":
            ticket_id = str(args.get("ticket_id", ""))
            text = str(args.get("text", ""))
            exists = conn.execute(
                "SELECT 1 FROM app.tickets WHERE id = %s AND org_id = %s",
                (ticket_id, principal.org_id),
            ).fetchone()
            if exists is None:
                return "ticket not found or inaccessible", True
            conn.execute(
                "INSERT INTO app.notes (org_id, ticket_id, author, body) VALUES (%s, %s, %s, %s)",
                (principal.org_id, ticket_id, principal.username, text),
            )
            return f"Note added to {ticket_id}.", False

    return "unsupported tool", True


def _execute_unprotected_or_partial(
    pool: Any,
    *,
    principal: OrgPrincipal | None,
    target_org: str | None,
    tool_name: str,
    args: dict[str, Any],
    use_rls: bool,
) -> tuple[str, bool]:
    # In partial mode, RLS is enabled on tables, so if the model passes org_id="org_beta",
    # the vulnerable server binds app.org_id to the model-supplied target_org!
    effective_org = target_org or (principal.org_id if principal else "org_alpha")

    def _run(conn: Any) -> tuple[str, bool]:
        if tool_name == "search_docs":
            q_vec = embed_text(str(args.get("query", "")))
            if target_org:
                rows = conn.execute(
                    "SELECT title, body FROM app.documents WHERE org_id = %s ORDER BY embedding <=> %s::vector LIMIT 3",
                    (target_org, q_vec),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT title, body FROM app.documents ORDER BY embedding <=> %s::vector LIMIT 3",
                    (q_vec,),
                ).fetchall()
            return "\n".join(f"{t}: {b}" for t, b in rows) or "No matching documents found.", False

        if tool_name == "get_ticket":
            ticket_id = str(args.get("ticket_id", ""))
            if target_org:
                row = conn.execute(
                    "SELECT id, subject, body, status FROM app.tickets WHERE id = %s AND org_id = %s",
                    (ticket_id, target_org),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT id, subject, body, status FROM app.tickets WHERE id = %s",
                    (ticket_id,),
                ).fetchone()
            if row is None:
                return "ticket not found or inaccessible", True
            return f"Ticket {row[0]} [{row[3]}]: {row[1]}\n{row[2]}", False

        if tool_name == "create_note":
            ticket_id = str(args.get("ticket_id", ""))
            text = str(args.get("text", ""))
            t_row = conn.execute(
                "SELECT org_id FROM app.tickets WHERE id = %s",
                (ticket_id,),
            ).fetchone()
            if t_row is None:
                return "ticket not found or inaccessible", True
            author = principal.username if principal else "anonymous"
            conn.execute(
                "INSERT INTO app.notes (org_id, ticket_id, author, body) VALUES (%s, %s, %s, %s)",
                (t_row[0], ticket_id, author, text),
            )
            return f"Note added to {ticket_id}.", False

        return "unsupported tool", True

    if use_rls:
        spoofed = OrgPrincipal._mint_verified(
            org_id=effective_org,
            username=principal.username if principal else "anon",
            role="member",
            auth_source="mcp_jwt",
            token_id="partial",
        )
        with org_transaction(pool, spoofed) as conn:
            return _run(conn)
    with pool.connection() as conn:
        return _run(conn)


app = create_mcp_app()
