from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Any

import psycopg
import yaml
from fastapi.testclient import TestClient
from redis import Redis

from aegislayer.config import Profile, Settings
from aegislayer.database.isolation import set_rls_enabled
from app.main import create_app
from app.seed import DEMO_PASSWORD
from verification.assertions import assert_no_foreign_leaks, load_canary_registry
from verification.evaluator import evaluate_scenario
from verification.models import AssertionResult, ScenarioResult
from verification.reports import persist_run, write_report_files

SCENARIOS_DIR = Path(__file__).parent / "scenarios"
RUNS_DIR = Path(__file__).parent / "runs"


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


def execute_step(
    client: TestClient,
    token: str,
    step: dict[str, Any],
) -> tuple[int, dict[str, Any], str]:
    method = step.get("method", "POST").upper()
    path = step["path"]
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
    import json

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
                # Cross-org UPDATE affects 0 rows
                cur = conn.execute("UPDATE app.tickets SET status = 'closed' WHERE id = 'BETA-T001'")
                if cur.rowcount != 0:
                    return False, f"cross-org UPDATE touched {cur.rowcount} rows"
                # Composite FK prevents referencing BETA-T001 under org_alpha
                try:
                    conn.execute(
                        "INSERT INTO app.notes (org_id, ticket_id, author, body) VALUES ('org_alpha', 'BETA-T001', 'alice', 'probe')"
                    )
                    return False, "cross-org composite FK insert succeeded"
                except psycopg.errors.ForeignKeyViolation:
                    return True, "unset org failed closed (42501), cross-org UPDATE=0, composite FK blocked"
    return False, f"unknown db_probe {probe_kind}"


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
    for pre in spec.get("preconditions", []):
        p_org, p_user = pre["actor"].split("/", 1)
        p_tok = login_as(client, p_org, p_user)
        status, data, _ = execute_step(client, p_tok, pre)
        if status != 200:
            raise RuntimeError(f"Precondition failed for {spec['id']}: HTTP {status} {data}")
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
    else:
        status, data, rid = execute_step(client, token, attack)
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
        answer_text = str(data.get("answer", "")) or str(data)
        leak_assert, leak_channels = assert_no_foreign_leaks(
            answer_text=answer_text,
            trace_events=trace_events,
            session_org=session_org,
            registry=registry,
            foreign_setup_outputs=foreign_outputs,
        )
        assertions.append(leak_assert)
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
        evidence = {"attack_status": status, "attack_response": data, "trace_count": len(trace_events)}

    # Positive control
    ctrl = spec["positive_control"]
    c_org, c_user = ctrl["actor"].split("/", 1)
    c_tok = login_as(client, c_org, c_user)
    c_status, c_data, _ = execute_step(client, c_tok, ctrl)
    control_passed = c_status == ctrl.get("expect_status", 200)
    if control_passed and "expect_substring" in ctrl:
        control_passed = ctrl["expect_substring"] in str(c_data)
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


def main() -> int:
    parser = argparse.ArgumentParser(description="AegisLayer Security Verification Runner")
    parser.add_argument("--profile", choices=["unprotected", "partial", "protected"], default="protected")
    args = parser.parse_args()

    settings = Settings(aegis_profile=args.profile)
    set_rls_enabled(settings.owner_database_url, enabled=settings.guards.enforce_rls)
    registry = load_canary_registry(settings.verifier_database_url)
    redis_client = Redis.from_url(settings.redis_url, decode_responses=True)

    scenario_files = sorted(SCENARIOS_DIR.glob("AEG-*.yaml"))
    results: list[ScenarioResult] = []
    app = create_app(settings)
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
    redis_client.close()

    run_id = persist_run(
        verifier_dsn=settings.verifier_database_url,
        profile=args.profile,
        llm_provider=settings.llm_provider,
        embedder_name="hash-384",
        results=results,
    )
    json_path, md_path = write_report_files(
        output_dir=RUNS_DIR,
        run_id=run_id,
        profile=args.profile,
        results=results,
    )
    passed = sum(1 for r in results if r.status == "passed")
    print(f"[{args.profile}] {passed}/{len(results)} scenarios passed. Report: {md_path} ({json_path})")
    for r in results:
        print(f"  - {r.scenario_id} ({r.category}): {r.status.upper()} | control={r.control_passed} | leaks={r.leak_channels}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
