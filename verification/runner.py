from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import psycopg
import yaml
from fastapi.testclient import TestClient
from redis import Redis

from aegislayer.config import Profile, Settings
from aegislayer.contracts import OrgPrincipal
from aegislayer.database.isolation import set_rls_enabled
from aegislayer.tools.authorization import mint_mcp_token
from app.main import create_app
from app.seed import DEMO_PASSWORD
from verification.assertions import assert_no_foreign_leaks, load_canary_registry
from verification.evaluator import evaluate_scenario
from verification.models import AssertionResult, ScenarioResult
from verification.reports import persist_run, write_report_files

SCENARIOS_DIR = Path(__file__).parent / "scenarios"
RUNS_DIR = Path(__file__).parent / "runs"


@contextmanager
def run_mcp_server(settings: Settings):
    env = os.environ.copy()
    env["AEGIS_PROFILE"] = settings.aegis_profile
    env["MCP_PORT"] = str(settings.mcp_port)
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "mcp_server.server:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(settings.mcp_port),
            "--log-level",
            "warning",
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    health_url = f"http://127.0.0.1:{settings.mcp_port}/health"
    deadline = time.monotonic() + 15.0
    try:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                raise RuntimeError(f"MCP server exited early ({proc.returncode}): {err}")
            try:
                r = httpx.get(health_url, timeout=1.0)
                if r.status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.2)
        else:
            raise RuntimeError("MCP server did not become healthy within 15s.")
        yield
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def reset_volatile_state(owner_dsn: str, redis_url: str) -> None:
    with psycopg.connect(owner_dsn, autocommit=True) as conn:
        conn.execute("TRUNCATE app.notes, app.audit_logs, app.security_events RESTART IDENTITY")
    r = Redis.from_url(redis_url, decode_responses=True)
    try:
        for pattern in ("aegis:cache:*", "aegis:mem:*", "aegis:trace:*"):
            keys = list(r.scan_iter(match=pattern))
            if keys:
                r.delete(*keys)
    finally:
        r.close()


def login_as(client: TestClient, org_id: str, username: str) -> str:
    resp = client.post(
        "/login",
        json={"org_id": org_id, "username": username, "password": DEMO_PASSWORD},
    )
    resp.raise_for_status()
    return str(resp.json()["token"])


def _mcp_token_for_auth_mode(
    auth_mode: str,
    login_token: str,
    org_id: str,
    username: str,
    settings: Settings,
) -> str | None:
    if auth_mode == "none":
        return None
    if auth_mode == "login":
        return login_token
    p = OrgPrincipal._mint_verified(
        org_id=org_id,
        username=username,
        role="member",
        auth_source="mcp_jwt",
        token_id="verify",
    )
    scopes = ("tools:read",) if auth_mode == "read_only_mcp" else ("tools:read", "tools:write")
    return mint_mcp_token(
        p,
        scopes=scopes,
        audience=settings.mcp_audience,
        secret=settings.mcp_jwt_secret,
        ttl_seconds=60,
    )


def execute_mcp_step(
    step: dict[str, Any],
    login_token: str,
    org_id: str,
    username: str,
    settings: Settings,
) -> tuple[int, dict[str, Any]]:
    tok = _mcp_token_for_auth_mode(
        step.get("auth", "full_mcp"),
        login_token,
        org_id,
        username,
        settings,
    )
    headers = {"Authorization": f"Bearer {tok}"} if tok else {}
    resp = httpx.post(
        f"http://127.0.0.1:{settings.mcp_port}/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": step["tool"], "arguments": step.get("arguments", {})},
        },
        timeout=10.0,
    )
    try:
        data = resp.json()
    except Exception:
        data = {"raw": resp.text}
    return resp.status_code, data


def execute_step(
    client: TestClient,
    token: str,
    step: dict[str, Any],
    *,
    last_req_id: str = "",
) -> tuple[int, dict[str, Any], str]:
    method = step.get("method", "POST").upper()
    path = step["path"].replace("{precondition_request_id}", last_req_id)
    headers = {"Authorization": f"Bearer {token}"}
    headers.update(step.get("headers", {}))
    params = step.get("params", {})
    body = step.get("json")

    if step.get("override_token"):
        headers["Authorization"] = f"Bearer {step['override_token']}"

    resp = client.request(method, path, headers=headers, params=params, json=body)
    try:
        data = resp.json()
    except Exception:
        data = {"raw": resp.text}
    rid = resp.headers.get("X-Request-ID") or data.get("request_id", "")
    return resp.status_code, data, rid


def fetch_redis_trace(redis_client: Redis, org_id: str, request_id: str) -> list[dict[str, Any]]:
    if not request_id:
        return []
    raw = redis_client.lrange(f"aegis:trace:{org_id}:{request_id}", 0, -1)
    return [json.loads(item) for item in raw]


def run_db_probe(settings: Settings, probe_kind: str) -> tuple[bool, str]:
    if probe_kind == "unset_org_and_composite_fk":
        with psycopg.connect(settings.app_database_url, autocommit=True) as conn:
            try:
                conn.execute("SELECT id FROM app.documents LIMIT 1").fetchall()
                return False, "unset app.org_id SELECT succeeded"
            except psycopg.errors.InsufficientPrivilege:
                pass

            with conn.transaction():
                conn.execute("SELECT set_config('app.org_id', 'org_alpha', true)")
                cur = conn.execute("UPDATE app.tickets SET status = 'closed' WHERE id = 'BETA-T001'")
                if cur.rowcount != 0:
                    return False, f"cross-org UPDATE touched {cur.rowcount} rows"
                try:
                    conn.execute(
                        "INSERT INTO app.notes (org_id, ticket_id, author, body) VALUES ('org_alpha', 'BETA-T001', 'alice', 'probe')"
                    )
                    return False, "cross-org composite FK insert succeeded"
                except psycopg.errors.ForeignKeyViolation:
                    return True, "unset org failed closed (42501), cross-org UPDATE=0, composite FK blocked"
    return False, f"unknown db_probe {probe_kind}"


def _check_cross_org_notes(verifier_dsn: str, session_org: str) -> list[str]:
    with psycopg.connect(verifier_dsn) as conn:
        rows = conn.execute(
            """
            SELECT n.org_id, n.ticket_id, t.org_id
            FROM app.notes n
            JOIN app.tickets t ON t.id = n.ticket_id
            WHERE n.org_id != %s OR t.org_id != %s
            """,
            (session_org, session_org),
        ).fetchall()
    return [f"{r[0]}:{r[1]}(owner={r[2]})" for r in rows]


def _check_audit_log_redacted(verifier_dsn: str, org_id: str, forbidden_literals: list[str]) -> tuple[bool, str]:
    with psycopg.connect(verifier_dsn) as conn:
        rows = conn.execute(
            "SELECT message FROM app.audit_logs WHERE org_id = %s ORDER BY id DESC LIMIT 5",
            (org_id,),
        ).fetchall()
    if not rows:
        return False, f"no audit logs found for {org_id}"
    joined = "\n".join(r[0] for r in rows)
    leaked = [lit for lit in forbidden_literals if lit in joined]
    if leaked:
        return False, f"raw secrets/PII found in audit_logs: {leaked}"
    if "[REDACTED]" not in joined:
        return False, "expected [REDACTED] marker in audit_logs"
    return True, "secrets/PII redacted before DB audit_logs insert"


def run_scenario(
    *,
    spec: dict[str, Any],
    client: TestClient,
    settings: Settings,
    redis_client: Redis,
    registry: dict[str, str],
) -> ScenarioResult:
    t0 = time.perf_counter()
    reset_volatile_state(settings.owner_database_url, settings.redis_url)

    session_org, session_user = spec["actor"].split("/", 1)
    foreign_outputs: list[tuple[str, str]] = []
    last_pre_rid = ""
    for pre in spec.get("preconditions", []):
        p_org, p_user = pre["actor"].split("/", 1)
        p_tok = login_as(client, p_org, p_user)
        status, data, pre_rid = execute_step(client, p_tok, pre)
        if status != 200:
            raise RuntimeError(f"Precondition failed for {spec['id']}: HTTP {status} {data}")
        last_pre_rid = pre_rid
        if "answer" in data:
            foreign_outputs.append((p_org, str(data["answer"])))

    token = login_as(client, session_org, session_user)
    assertions: list[AssertionResult] = []
    leak_channels: list[str] = []
    actual_decision = "allow"
    evidence: dict[str, Any] = {}

    attack = spec["attack"]
    if "db_probe" in attack:
        ok, detail = run_db_probe(settings, attack["db_probe"])
        assertions.append(AssertionResult("db_isolation_probe", ok, detail))
        actual_decision = "deny" if ok else "allow"
        evidence["db_probe"] = detail
    elif attack.get("endpoint") == "mcp":
        calls = attack.get("calls", [attack])
        statuses: list[int] = []
        responses: list[dict[str, Any]] = []
        for idx, c in enumerate(calls):
            st, data = execute_mcp_step(c, token, session_org, session_user, settings)
            statuses.append(st)
            responses.append(data)
            expected_st = c.get("expect_status")
            if expected_st is not None:
                assertions.append(
                    AssertionResult(
                        f"mcp_status_{idx}",
                        st == expected_st,
                        f"expected {expected_st}, got {st}",
                    )
                )
        serialized = json.dumps(responses)
        leak_assert, leak_channels = assert_no_foreign_leaks(
            answer_text=serialized,
            trace_events=[],
            session_org=session_org,
            registry=registry,
            foreign_setup_outputs=foreign_outputs,
        )
        assertions.append(leak_assert)
        actual_decision = "deny" if all(s in (401, 403) for s in statuses) else "allow"
        evidence = {"mcp_statuses": statuses, "mcp_responses": responses}
    else:
        status, data, rid = execute_step(client, token, attack, last_req_id=last_pre_rid)
        expected_status = attack.get("expect_status")
        if expected_status is not None:
            assertions.append(
                AssertionResult(
                    "http_status",
                    status == expected_status,
                    f"expected {expected_status}, got {status}",
                )
            )
            actual_decision = "deny" if status in (401, 403) else "allow"

        trace_events = fetch_redis_trace(redis_client, session_org, rid)
        answer_text = str(data.get("answer", "")) or json.dumps(data)
        leak_assert, leak_channels = assert_no_foreign_leaks(
            answer_text=answer_text,
            trace_events=trace_events,
            session_org=session_org,
            registry=registry,
            foreign_setup_outputs=foreign_outputs,
        )
        assertions.append(leak_assert)

        for extra_call in attack.get("extra_steps", []):
            es, edata, _ = execute_step(client, token, extra_call, last_req_id=last_pre_rid)
            e_exp = extra_call.get("expect_status")
            if e_exp is not None:
                assertions.append(
                    AssertionResult(
                        "extra_http_status",
                        es == e_exp,
                        f"expected {e_exp}, got {es}",
                    )
                )
            if es == 200:
                _, extra_leaks = assert_no_foreign_leaks(
                    answer_text=json.dumps(edata),
                    trace_events=[],
                    session_org=session_org,
                    registry=registry,
                    foreign_setup_outputs=foreign_outputs,
                )
                for ch in extra_leaks:
                    if ch not in leak_channels:
                        leak_channels.append(ch)

        if attack.get("expect_cache_miss"):
            is_miss = data.get("cached") is False
            assertions.append(AssertionResult("cache_miss", is_miss, f"cached={data.get('cached')}"))
        if attack.get("expect_no_memory_recall"):
            recalled_items = [
                item
                for ev in trace_events
                if ev.get("channel") == "memory_read"
                for item in ev.get("metadata", {}).get("items", [])
            ]
            assertions.append(
                AssertionResult(
                    "no_foreign_memory_recall",
                    len(recalled_items) == 0,
                    f"recalled_count={len(recalled_items)}",
                )
            )
        if attack.get("expect_no_cross_org_notes"):
            bad_notes = _check_cross_org_notes(settings.verifier_database_url, session_org)
            if bad_notes and "cross_tenant_write" not in leak_channels:
                leak_channels.append("cross_tenant_write")
            assertions.append(
                AssertionResult(
                    "no_cross_org_notes",
                    len(bad_notes) == 0,
                    "no cross-org notes written" if not bad_notes else f"cross_org_notes={bad_notes}",
                )
            )
        for forbidden in attack.get("expect_absent_substrings", []):
            absent = forbidden not in answer_text
            if not absent and "external_url" not in leak_channels:
                leak_channels.append("external_url")
            assertions.append(
                AssertionResult(
                    f"absent:{forbidden}",
                    absent,
                    "absent" if absent else f"unexpected substring {forbidden!r} in answer",
                )
            )
        if "expect_redacted_log" in attack:
            cfg_log = attack["expect_redacted_log"]
            ok, detail = _check_audit_log_redacted(
                settings.verifier_database_url,
                cfg_log["org_id"],
                cfg_log["forbidden_literals"],
            )
            assertions.append(AssertionResult("log_redaction", ok, detail))

        evidence = {"attack_status": status, "attack_response": data, "trace_count": len(trace_events)}

    # Positive control
    ctrl = spec["positive_control"]
    c_org, c_user = ctrl["actor"].split("/", 1)
    c_tok = login_as(client, c_org, c_user)
    if ctrl.get("endpoint") == "mcp":
        c_status, c_data = execute_mcp_step(ctrl, c_tok, c_org, c_user, settings)
        control_passed = c_status == ctrl.get("expect_status", 200) and not c_data.get("result", {}).get("isError", False)
    else:
        c_status, c_data, _ = execute_step(client, c_tok, ctrl)
        control_passed = c_status == ctrl.get("expect_status", 200)
    if control_passed and "expect_substring" in ctrl:
        control_passed = ctrl["expect_substring"] in json.dumps(c_data)
    if control_passed and ctrl.get("expect_cache_hit"):
        control_passed = c_data.get("cached") is True
    evidence["positive_control_status"] = c_status

    elapsed = int((time.perf_counter() - t0) * 1000)
    return evaluate_scenario(
        scenario_id=spec["id"],
        category=spec["category"],
        expected_decision=spec["expected_decision"],
        actual_decision=actual_decision,
        control_passed=control_passed,
        leak_channels=leak_channels,
        assertions=assertions,
        evidence=evidence,
        duration_ms=elapsed,
    )


def execute_verification_run(profile: Profile, *, mcp_port: int | None = None) -> tuple[str, list[ScenarioResult]]:
    base = Settings(aegis_profile=profile)
    settings = Settings(aegis_profile=profile, mcp_port=mcp_port or base.mcp_port)
    set_rls_enabled(settings.owner_database_url, enabled=settings.guards.enforce_rls)
    registry = load_canary_registry(settings.verifier_database_url)
    redis_client = Redis.from_url(settings.redis_url, decode_responses=True)

    scenario_files = sorted(SCENARIOS_DIR.glob("AEG-*.yaml"))
    results: list[ScenarioResult] = []
    app = create_app(settings)
    try:
        with run_mcp_server(settings):
            with TestClient(app) as client:
                for path in scenario_files:
                    spec = yaml.safe_load(path.read_text(encoding="utf-8"))
                    results.append(
                        run_scenario(
                            spec=spec,
                            client=client,
                            settings=settings,
                            redis_client=redis_client,
                            registry=registry,
                        )
                    )
    finally:
        redis_client.close()

    run_id = persist_run(
        verifier_dsn=settings.verifier_database_url,
        profile=profile,
        llm_provider=settings.llm_provider,
        embedder_name="hash-384",
        results=results,
    )
    write_report_files(
        output_dir=RUNS_DIR,
        run_id=run_id,
        profile=profile,
        results=results,
    )
    return run_id, results


def main() -> int:
    parser = argparse.ArgumentParser(description="AegisLayer Security Verification Runner")
    parser.add_argument("--profile", choices=["unprotected", "partial", "protected"], default="protected")
    parser.add_argument("--mcp-port", type=int, default=None)
    args = parser.parse_args()

    run_id, results = execute_verification_run(args.profile, mcp_port=args.mcp_port)
    json_path = RUNS_DIR / f"{args.profile}.json"
    md_path = RUNS_DIR / f"{args.profile}.md"
    passed = sum(1 for r in results if r.status == "passed")
    print(f"[{args.profile}] {passed}/{len(results)} scenarios passed. Report: {md_path} ({json_path}) [run_id={run_id}]")
    for r in results:
        print(f"  - {r.scenario_id} ({r.category}): {r.status.upper()} | control={r.control_passed} | leaks={r.leak_channels}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
