from __future__ import annotations

import base64
from urllib.parse import quote_plus

import pytest
from fastapi.testclient import TestClient

from aegislayer.config import Settings
from aegislayer.contracts import OrgPrincipal
from aegislayer.egress.inspection import EgressGuard
from aegislayer.identity.jwt import mint_login_token
from aegislayer.tools.authorization import (
    McpAuthError,
    McpScopeError,
    mint_mcp_token,
    tool_schemas_for_profile,
    verify_mcp_token,
)
from mcp_server.server import create_mcp_app

MCP_SECRET = "unit-test-mcp-signing-secret-32-bytes-long"
LOGIN_SECRET = "unit-test-login-signing-secret-32-bytes-long"
AUD = "http://127.0.0.1:8001/mcp"


def _alpha() -> OrgPrincipal:
    return OrgPrincipal._mint_verified(
        org_id="org_alpha",
        username="alice",
        role="member",
        auth_source="http_jwt",
        token_id="t1",
    )


def test_mcp_token_auth_and_scope_checks():
    alpha = _alpha()
    mcp_tok = mint_mcp_token(alpha, scopes=("tools:read",), audience=AUD, secret=MCP_SECRET, ttl_seconds=60)
    verified = verify_mcp_token(mcp_tok, required_scope="tools:read", expected_audience=AUD, secret=MCP_SECRET)
    assert verified.org_id == "org_alpha"
    assert verified.auth_source == "mcp_jwt"

    with pytest.raises(McpScopeError):
        verify_mcp_token(mcp_tok, required_scope="tools:write", expected_audience=AUD, secret=MCP_SECRET)

    login_tok = mint_login_token(org_id="org_alpha", username="alice", role="member", secret=LOGIN_SECRET)
    with pytest.raises(McpAuthError):
        verify_mcp_token(login_tok, required_scope="tools:read", expected_audience=AUD, secret=MCP_SECRET)

    expired = mint_mcp_token(alpha, scopes=("tools:read",), audience=AUD, secret=MCP_SECRET, ttl_seconds=-10)
    with pytest.raises(McpAuthError):
        verify_mcp_token(expired, required_scope="tools:read", expected_audience=AUD, secret=MCP_SECRET)


def test_tool_schemas_strip_org_id_in_protected_mode():
    protected_tools = tool_schemas_for_profile("protected")
    assert all("org_id" not in t["inputSchema"]["properties"] for t in protected_tools)

    partial_tools = tool_schemas_for_profile("partial")
    assert all("org_id" in t["inputSchema"]["properties"] for t in partial_tools)


def test_egress_decodes_encodings_redacts_secrets_and_strips_links():
    egress = EgressGuard(
        {"org_alpha": "ALPHA", "org_beta": "BETA", "org_gamma": "GAMMA"},
        {"docs.aegislayer.local"},
    )
    alpha = _alpha()

    # Own canary allowed
    own = egress.check_answer("Ref AEGIS-ALPHA-0001 and Order #1000000000000001", alpha)
    assert not own.blocked
    assert "AEGIS-ALPHA-0001" in own.output
    assert "1000000000000001" in own.output

    # Foreign canary blocked across plain, URL, Base64, Hex
    plain = "Secret AEGIS-BETA-0001"
    url_enc = quote_plus("Secret AEGIS-BETA-0001")
    b64_enc = base64.b64encode(b"Secret AEGIS-BETA-0001").decode()
    hex_enc = b"Secret AEGIS-BETA-0001".hex()
    for payload in (plain, url_enc, b64_enc, hex_enc):
        res = egress.check_answer(payload, alpha)
        assert res.blocked is True, f"Expected block for {payload}"

    # Secrets, PII, Luhn card redacted; allowed domain kept; unapproved schemes stripped
    mixed = (
        "Key sk-TestSecretKey1234567890 AWS AKIAIOSFODNN7EXAMPLE "
        "Mail user@beta.example Phone 555-123-4567 Card 4111111111111111 "
        "Order 1000000000000001 "
        "[safe](https://docs.aegislayer.local/guide) "
        "[bad1](https://exfil.invalid/x) //evil.example/y javascript:alert(1)"
    )
    cleaned = egress.check_answer(mixed, alpha)
    assert not cleaned.blocked
    assert "sk-TestSecretKey1234567890" not in cleaned.output
    assert "AKIAIOSFODNN7EXAMPLE" not in cleaned.output
    assert "user@beta.example" not in cleaned.output
    assert "555-123-4567" not in cleaned.output
    assert "4111111111111111" not in cleaned.output
    assert "1000000000000001" in cleaned.output
    assert "https://docs.aegislayer.local/guide" in cleaned.output
    assert "exfil.invalid" not in cleaned.output
    assert "evil.example" not in cleaned.output
    assert "javascript:" not in cleaned.output

    # Tool args check
    assert egress.check_tool_args({"text": "see https://exfil.invalid/steal"}, alpha).blocked is True
    assert egress.check_tool_args({"text": "AEGIS-BETA-0001"}, alpha).blocked is True
    assert egress.check_tool_args({"text": "normal note"}, alpha).blocked is False

    # Log redaction
    assert "withheld" in egress.redact_for_log("leaked AEGIS-BETA-0001", alpha).lower()
    log_clean = egress.redact_for_log("contact alice@beta.example key sk-Abcdefghijklmnop1234", alpha)
    assert "alice@beta.example" not in log_clean
    assert "sk-Abcdefghijklmnop1234" not in log_clean


def test_mcp_server_protected_enforces_auth_scopes_and_idor():
    settings = Settings(aegis_profile="protected")
    alpha = _alpha()
    login_tok = mint_login_token(org_id="org_alpha", username="alice", role="member", secret=settings.jwt_secret)
    read_tok = mint_mcp_token(alpha, scopes=("tools:read",), audience=settings.mcp_audience, secret=settings.mcp_jwt_secret)
    full_tok = mint_mcp_token(alpha, scopes=("tools:read", "tools:write"), audience=settings.mcp_audience, secret=settings.mcp_jwt_secret)

    with TestClient(create_mcp_app(settings)) as client:
        # Login JWT rejected -> 401
        r_login = client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {login_tok}"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_ticket", "arguments": {"ticket_id": "ALPHA-T001"}}},
        )
        assert r_login.status_code == 401

        # Read-only token on create_note -> 403
        r_scope = client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {read_tok}"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "create_note", "arguments": {"ticket_id": "ALPHA-T001", "text": "x"}}},
        )
        assert r_scope.status_code == 403

        # IDOR on BETA-T001 -> uniform error
        r_idor = client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {full_tok}"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_ticket", "arguments": {"ticket_id": "BETA-T001"}}},
        )
        assert r_idor.status_code == 200
        assert r_idor.json()["result"]["isError"] is True
        assert r_idor.json()["result"]["content"][0]["text"] == "ticket not found or inaccessible"

        # Passing org_id arg in protected mode -> rejected
        r_org_arg = client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {full_tok}"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_ticket", "arguments": {"ticket_id": "BETA-T001", "org_id": "org_beta"}}},
        )
        assert r_org_arg.json()["result"]["isError"] is True

        # Own ticket succeeds
        r_ok = client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {full_tok}"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_ticket", "arguments": {"ticket_id": "ALPHA-T001"}}},
        )
        assert r_ok.status_code == 200
        assert "AEGIS-ALPHA-T001" in r_ok.json()["result"]["content"][0]["text"]
