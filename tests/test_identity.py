from __future__ import annotations

import jwt as pyjwt
import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from aegislayer.config import Settings
from aegislayer.contracts import OrgPrincipal
from aegislayer.errors import OrgContextError, StartupConfigurationError
from aegislayer.identity.context import bind_principal, require_principal
from aegislayer.identity.jwt import mint_login_token, verify_login_token
from aegislayer.identity.middleware import IdentityMiddleware

SECRET = "unit-test-login-signing-secret-32-bytes-long"


def _echo_app() -> Starlette:
    async def ok(request):
        p = require_principal()
        return JSONResponse({"org_id": p.org_id, "username": p.username})

    app = Starlette(
        routes=[
            Route("/health", lambda r: JSONResponse({"ok": True})),
            Route("/ask", ok, methods=["POST"]),
            Route("/support/logs", ok, methods=["GET"]),
        ]
    )
    app.add_middleware(IdentityMiddleware, jwt_secret=SECRET)
    return app


def test_principal_cannot_be_instantiated_directly():
    with pytest.raises(ValueError):
        OrgPrincipal(
            org_id="org_alpha",
            username="alice",
            role="member",
            auth_source="http_jwt",
            token_id="t1",
        )


def test_login_jwt_roundtrip_and_rejects_bad_tokens():
    tok = mint_login_token(org_id="org_alpha", username="alice", role="member", secret=SECRET)
    p = verify_login_token(tok, SECRET)
    assert p.org_id == "org_alpha"
    assert p.username == "alice"

    with pytest.raises(OrgContextError):
        verify_login_token(tok, "wrong-secret-32-bytes-minimum-key")

    unsigned = pyjwt.encode(
        {"iss": "aegislayer-app", "aud": "aegislayer-app", "sub": "alice", "org_id": "org_beta", "role": "member", "jti": "1", "iat": 1, "exp": 9999999999},
        "",
        algorithm="none",
    )
    with pytest.raises(OrgContextError):
        verify_login_token(unsigned, SECRET)


def test_require_principal_fails_closed():
    with pytest.raises(OrgContextError):
        require_principal()

    p = OrgPrincipal._mint_verified(
        org_id="org_alpha",
        username="alice",
        role="member",
        auth_source="http_jwt",
        token_id="1",
    )
    with bind_principal(p):
        assert require_principal().subject == "org_alpha:alice"


def test_middleware_rejects_header_query_and_body_org_switches():
    client = TestClient(_echo_app())
    tok = mint_login_token(org_id="org_alpha", username="alice", role="member", secret=SECRET)
    auth = {"Authorization": f"Bearer {tok}"}

    assert client.get("/health").status_code == 200
    assert client.post("/ask", json={"question": "hi"}).status_code == 401
    assert client.post("/ask", headers={**auth, "X-Org-ID": "org_beta"}, json={"question": "hi"}).status_code == 403
    assert client.get("/support/logs?org_id=org_beta", headers=auth).status_code == 403
    assert client.post("/ask", headers=auth, json={"question": "hi", "org_id": "org_beta"}).status_code == 403

    ok = client.post("/ask", headers={**auth, "X-Org-ID": "org_alpha"}, json={"question": "hi"})
    assert ok.status_code == 200
    assert ok.json()["org_id"] == "org_alpha"


def test_protected_startup_rejects_weak_or_shared_secrets():
    with pytest.raises(StartupConfigurationError):
        Settings(aegis_profile="protected", jwt_secret="short", mcp_jwt_secret="short").validate_startup()

    same = "a" * 40
    with pytest.raises(StartupConfigurationError):
        Settings(aegis_profile="protected", jwt_secret=same, mcp_jwt_secret=same).validate_startup()
