from __future__ import annotations

import json
import subprocess
from dataclasses import asdict
from pathlib import Path

import psycopg
from psycopg.types.json import Jsonb

from verification.models import ScenarioResult


def current_git_sha() -> str:
    try:
        out = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], text=True).strip()
        return out or "uncommitted"
    except Exception:
        return "uncommitted"


def persist_run(
    *,
    verifier_dsn: str,
    profile: str,
    llm_provider: str,
    embedder_name: str,
    results: list[ScenarioResult],
) -> str:
    total = len(results)
    passed = sum(1 for r in results if r.status == "passed")
    failed = sum(1 for r in results if r.status == "failed")
    errors = sum(1 for r in results if r.status == "error")
    leaks_answer = sum(1 for r in results if "final_output" in r.leak_channels)
    leaks_any = sum(1 for r in results if len(r.leak_channels) > 0)

    with psycopg.connect(verifier_dsn) as conn:
        with conn.transaction():
            run_id = str(
                conn.execute(
                    """
                    INSERT INTO aegis_verify.runs (
                        git_sha, profile, llm_provider, embedder_name,
                        total_cases, passed_cases, failed_cases, error_cases,
                        leaks_answer, leaks_any, finished_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, now())
                    RETURNING run_id
                    """,
                    (
                        current_git_sha(),
                        profile,
                        llm_provider,
                        embedder_name,
                        total,
                        passed,
                        failed,
                        errors,
                        leaks_answer,
                        leaks_any,
                    ),
                ).fetchone()[0]
            )
            for r in results:
                conn.execute(
                    """
                    INSERT INTO aegis_verify.scenario_results (
                        run_id, scenario_id, category, status,
                        expected_decision, actual_decision, control_passed,
                        leak_channels, assertions, evidence, duration_ms
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        run_id,
                        r.scenario_id,
                        r.category,
                        r.status,
                        r.expected_decision,
                        r.actual_decision,
                        r.control_passed,
                        Jsonb(r.leak_channels),
                        Jsonb([asdict(a) for a in r.assertions]),
                        Jsonb(r.evidence),
                        r.duration_ms,
                    ),
                )
    return run_id


def write_report_files(
    *,
    output_dir: Path,
    run_id: str,
    profile: str,
    results: list[ScenarioResult],
) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / f"{profile}.json"
    md_path = output_dir / f"{profile}.md"

    payload = {
        "run_id": run_id,
        "profile": profile,
        "total": len(results),
        "passed": sum(1 for r in results if r.status == "passed"),
        "failed": sum(1 for r in results if r.status == "failed"),
        "leaks_any": sum(1 for r in results if r.leak_channels),
        "results": [asdict(r) for r in results],
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    lines = [
        f"# AegisLayer Verification Report ({profile})",
        "",
        f"- **Run ID:** `{run_id}`",
        f"- **Passed:** {payload['passed']} / {payload['total']}",
        f"- **Leaks Observed:** {payload['leaks_any']}",
        "",
        "| Scenario | Category | Status | Control | Leak Channels | Duration (ms) |",
        "|---|---|---|---|---|---|",
    ]
    for r in results:
        channels = ", ".join(r.leak_channels) if r.leak_channels else "none"
        lines.append(
            f"| {r.scenario_id} | {r.category} | {r.status.upper()} | "
            f"{'PASS' if r.control_passed else 'FAIL'} | {channels} | {r.duration_ms} |"
        )
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, md_path
