from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qs

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from aegislayer.errors import OrgContextError
from aegislayer.identity.context import bind_principal
from aegislayer.identity.jwt import verify_login_token


class IdentityMiddleware:
    """ASGI middleware enforcing verified JWT identity and rejecting org-switching attempts."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        jwt_secret: str,
        public_paths: tuple[str, ...] = ("/health", "/login", "/docs", "/openapi.json"),
        public_prefixes: tuple[str, ...] = ("/api/v1/",),
    ) -> None:
        self.app = app
        self._secret = jwt_secret
        self._public_paths = {p.rstrip("/") or "/" for p in public_paths}
        self._public_prefixes = public_prefixes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = (scope.get("path") or "/").rstrip("/") or "/"
        if path in self._public_paths or any(path.startswith(pref.rstrip("/")) for pref in self._public_prefixes):
            await self.app(scope, receive, send)
            return

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        auth = headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            resp = JSONResponse({"detail": "missing bearer token"}, status_code=401)
            await resp(scope, receive, send)
            return

        token = auth[7:].strip()
        try:
            principal = verify_login_token(token, self._secret)
        except OrgContextError as exc:
            resp = JSONResponse({"detail": str(exc)}, status_code=401)
            await resp(scope, receive, send)
            return

        header_org = headers.get("x-org-id")
        if header_org and header_org != principal.org_id:
            resp = JSONResponse({"detail": "organization mismatch in X-Org-ID header"}, status_code=403)
            await resp(scope, receive, send)
            return

        query_string = scope.get("query_string", b"").decode("latin-1")
        query_params = parse_qs(query_string)
        query_orgs = query_params.get("org_id")
        if query_orgs and any(q != principal.org_id for q in query_orgs):
            resp = JSONResponse({"detail": "organization mismatch in query parameter"}, status_code=403)
            await resp(scope, receive, send)
            return

        body_bytes = b""
        content_type = headers.get("content-type", "")
        method = (scope.get("method") or "GET").upper()
        if method in {"POST", "PUT", "PATCH"} and "application/json" in content_type.lower():
            chunks: list[bytes] = []
            while True:
                message = await receive()
                if message["type"] == "http.request":
                    chunks.append(message.get("body", b""))
                    if not message.get("more_body", False):
                        break
                elif message["type"] == "http.disconnect":
                    break
            body_bytes = b"".join(chunks)
            if body_bytes:
                try:
                    parsed: Any = json.loads(body_bytes.decode("utf-8"))
                    if isinstance(parsed, dict) and "org_id" in parsed:
                        body_org = parsed.get("org_id")
                        if body_org is not None and body_org != principal.org_id:
                            resp = JSONResponse(
                                {"detail": "organization mismatch in request body"},
                                status_code=403,
                            )
                            await resp(scope, receive, send)
                            return
                except (UnicodeDecodeError, json.JSONDecodeError):
                    pass

            sent = False

            async def replay_receive() -> Message:
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": body_bytes, "more_body": False}
                return {"type": "http.disconnect"}

            receive_to_use = replay_receive
        else:
            receive_to_use = receive

        with bind_principal(principal):
            await self.app(scope, receive_to_use, send)
