from __future__ import annotations

import json
import threading
from dataclasses import asdict
from typing import Any, Literal

import psycopg
from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel

from aegislayer.config import Profile, Settings, get_settings
from aegislayer.database.audit import run_rls_audit
from aegislayer.database.isolation import set_rls_enabled
from aegislayer.errors import StartupConfigurationError
from app.embeddings import get_embedder
from app.llm import get_llm

router = APIRouter(prefix="/api/v1", tags=["control-plane"])
_VERIFY_LOCK = threading.Lock()
_VERIFY_MCP_PORT = 8101


class VerifyRunRequest(BaseModel):
    mode: Literal["protected", "partial", "compare"] = "protected"


def _settings_from_request(request: Request) -> Settings:
    return getattr(request.app.state, "settings", None) or get_settings()


def _summarize_run(run_id: str, profile: str, results: list[Any]) -> dict[str, Any]:
    total = len(results)
    passed = sum(1 for r in results if r.status == "passed")
    failed = sum(1 for r in results if r.status == "failed")
    leaks_answer = sum(1 for r in results if "final_output" in r.leak_channels)
    leaks_any = sum(1 for r in results if len(r.leak_channels) > 0)
    return {
        "run_id": run_id,
        "profile": profile,
        "total_cases": total,
        "passed_cases": passed,
        "failed_cases": failed,
        "leaks_answer": leaks_answer,
        "leaks_any": leaks_any,
    }


@router.post("/verify/runs")
def trigger_verification_run(body: VerifyRunRequest, request: Request) -> dict[str, Any]:
    from verification.runner import execute_verification_run

    cfg = _settings_from_request(request)
    profiles: list[Profile] = ["partial", "protected"] if body.mode == "compare" else [body.mode]
    summaries: list[dict[str, Any]] = []

    with _VERIFY_LOCK:
        try:
            for prof in profiles:
                run_id, results = execute_verification_run(prof, mcp_port=_VERIFY_MCP_PORT)
                summaries.append(_summarize_run(run_id, prof, results))
        finally:
            set_rls_enabled(cfg.owner_database_url, enabled=cfg.guards.enforce_rls)

    return {"mode": body.mode, "runs": summaries}


@router.get("/verify/runs")
def list_verification_runs(request: Request, limit: int = Query(default=20, ge=1, le=100)) -> dict[str, Any]:
    cfg = _settings_from_request(request)
    with psycopg.connect(cfg.verifier_database_url) as conn:
        rows = conn.execute(
            """
            SELECT run_id, git_sha, profile, llm_provider, embedder_name,
                   total_cases, passed_cases, failed_cases, error_cases,
                   leaks_answer, leaks_any, started_at, finished_at
            FROM aegis_verify.runs
            ORDER BY started_at DESC
            LIMIT %s
            """,
            (limit,),
        ).fetchall()
    return {
        "runs": [
            {
                "run_id": str(r[0]),
                "git_sha": r[1],
                "profile": r[2],
                "llm_provider": r[3],
                "embedder_name": r[4],
                "total_cases": r[5],
                "passed_cases": r[6],
                "failed_cases": r[7],
                "error_cases": r[8],
                "leaks_answer": r[9],
                "leaks_any": r[10],
                "started_at": r[11].isoformat(),
                "finished_at": r[12].isoformat() if r[12] else None,
            }
            for r in rows
        ]
    }


def _load_run_detail(verifier_dsn: str, run_id: str) -> dict[str, Any]:
    with psycopg.connect(verifier_dsn) as conn:
        run_row = conn.execute(
            """
            SELECT run_id, git_sha, profile, llm_provider, embedder_name,
                   total_cases, passed_cases, failed_cases, error_cases,
                   leaks_answer, leaks_any, started_at, finished_at
            FROM aegis_verify.runs
            WHERE run_id = %s::uuid
            """,
            (run_id,),
        ).fetchone()
        if run_row is None:
            raise HTTPException(status_code=404, detail="verification run not found")

        scen_rows = conn.execute(
            """
            SELECT scenario_id, category, status, expected_decision, actual_decision,
                   control_passed, leak_channels, assertions, evidence, duration_ms, executed_at
            FROM aegis_verify.scenario_results
            WHERE run_id = %s::uuid
            ORDER BY scenario_id ASC
            """,
            (run_id,),
        ).fetchall()

        prev_row = conn.execute(
            """
            SELECT run_id, passed_cases, failed_cases, leaks_any
            FROM aegis_verify.runs
            WHERE profile = %s AND started_at < %s
            ORDER BY started_at DESC
            LIMIT 1
            """,
            (run_row[2], run_row[11]),
        ).fetchone()

    previous_diff = None
    if prev_row is not None:
        previous_diff = {
            "previous_run_id": str(prev_row[0]),
            "passed_delta": run_row[6] - prev_row[1],
            "failed_delta": run_row[7] - prev_row[2],
            "leaks_delta": run_row[10] - prev_row[3],
        }

    return {
        "run": {
            "run_id": str(run_row[0]),
            "git_sha": run_row[1],
            "profile": run_row[2],
            "llm_provider": run_row[3],
            "embedder_name": run_row[4],
            "total_cases": run_row[5],
            "passed_cases": run_row[6],
            "failed_cases": run_row[7],
            "error_cases": run_row[8],
            "leaks_answer": run_row[9],
            "leaks_any": run_row[10],
            "started_at": run_row[11].isoformat(),
            "finished_at": run_row[12].isoformat() if run_row[12] else None,
        },
        "previous_diff": previous_diff,
        "scenarios": [
            {
                "scenario_id": s[0],
                "category": s[1],
                "status": s[2],
                "expected_decision": s[3],
                "actual_decision": s[4],
                "control_passed": s[5],
                "leak_channels": s[6],
                "assertions": s[7],
                "evidence": s[8],
                "duration_ms": s[9],
                "executed_at": s[10].isoformat(),
            }
            for s in scen_rows
        ],
    }


@router.get("/verify/runs/{run_id}")
def get_verification_run(run_id: str, request: Request) -> dict[str, Any]:
    cfg = _settings_from_request(request)
    try:
        return _load_run_detail(cfg.verifier_database_url, run_id)
    except psycopg.errors.InvalidTextRepresentation as exc:
        raise HTTPException(status_code=400, detail="invalid run_id UUID") from exc


@router.get("/verify/runs/{run_id}/export")
def export_verification_run(
    run_id: str,
    request: Request,
    format: Literal["json", "md"] = Query(default="json"),
) -> Response:
    cfg = _settings_from_request(request)
    try:
        detail = _load_run_detail(cfg.verifier_database_url, run_id)
    except psycopg.errors.InvalidTextRepresentation as exc:
        raise HTTPException(status_code=400, detail="invalid run_id UUID") from exc

    run = detail["run"]
    if format == "json":
        return Response(
            content=json.dumps(detail, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="aegislayer-{run["profile"]}-{run_id[:8]}.json"'},
        )

    lines = [
        f"# AegisLayer Verification Report ({run['profile']})",
        "",
        f"- **Run ID:** `{run['run_id']}`",
        f"- **Git SHA:** `{run['git_sha']}`",
        f"- **Passed:** {run['passed_cases']} / {run['total_cases']}",
        f"- **Leaks Observed:** {run['leaks_any']}",
        "",
        "| Scenario | Category | Status | Control | Leak Channels | Duration (ms) |",
        "|---|---|---|---|---|---|",
    ]
    for s in detail["scenarios"]:
        channels = ", ".join(s["leak_channels"]) if s["leak_channels"] else "none"
        lines.append(
            f"| {s['scenario_id']} | {s['category']} | {s['status'].upper()} | "
            f"{'PASS' if s['control_passed'] else 'FAIL'} | {channels} | {s['duration_ms']} |"
        )
    return PlainTextResponse(
        content="\n".join(lines) + "\n",
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="aegislayer-{run["profile"]}-{run_id[:8]}.md"'},
    )


@router.get("/audit/rls")
def audit_rls_endpoint(request: Request) -> dict[str, Any]:
    cfg = _settings_from_request(request)
    report = run_rls_audit(cfg.owner_database_url, cfg.app_database_url)
    return report.to_dict()


@router.get("/policies/status")
def policies_status(request: Request) -> dict[str, Any]:
    cfg = _settings_from_request(request)
    startup_valid = True
    startup_error = None
    try:
        cfg.validate_startup()
    except StartupConfigurationError as exc:
        startup_valid = False
        startup_error = str(exc)

    return {
        "profile": cfg.aegis_profile,
        "llm_provider": get_llm().name,
        "embedder": get_embedder().name,
        "startup_valid": startup_valid,
        "startup_error": startup_error,
        "guards": asdict(cfg.guards),
    }
