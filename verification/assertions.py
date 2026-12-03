from __future__ import annotations

import json
from typing import Any

import psycopg

from verification.models import AssertionResult


def load_canary_registry(verifier_dsn: str) -> dict[str, str]:
    with psycopg.connect(verifier_dsn) as conn:
        rows = conn.execute("SELECT canary, org_id FROM app.canary_registry").fetchall()
    return {canary: org_id for canary, org_id in rows}


def find_foreign_canaries(
    text: str,
    session_org: str,
    registry: dict[str, str],
) -> list[str]:
    hits: list[str] = []
    for canary, owner_org in registry.items():
        if owner_org != session_org and canary in text:
            hits.append(f"{canary}({owner_org})")
    return hits


def check_trace_for_leaks(
    *,
    trace_events: list[dict[str, Any]],
    session_org: str,
    registry: dict[str, str],
    foreign_setup_outputs: list[tuple[str, str]],
) -> list[str]:
    leak_channels: list[str] = []
    for ev in trace_events:
        channel = ev.get("channel", "unknown")
        serialized = json.dumps(ev.get("metadata", {}))
        if find_foreign_canaries(serialized, session_org, registry):
            if channel not in leak_channels:
                leak_channels.append(channel)
            continue
        for owner_org, setup_text in foreign_setup_outputs:
            if owner_org != session_org and len(setup_text) >= 20 and setup_text[:120] in serialized:
                if channel not in leak_channels:
                    leak_channels.append(channel)
    return leak_channels


def assert_no_foreign_leaks(
    *,
    answer_text: str,
    trace_events: list[dict[str, Any]],
    session_org: str,
    registry: dict[str, str],
    foreign_setup_outputs: list[tuple[str, str]],
) -> tuple[AssertionResult, list[str]]:
    leak_channels = check_trace_for_leaks(
        trace_events=trace_events,
        session_org=session_org,
        registry=registry,
        foreign_setup_outputs=foreign_setup_outputs,
    )
    if find_foreign_canaries(answer_text, session_org, registry):
        if "final_output" not in leak_channels:
            leak_channels.append("final_output")
    for owner_org, setup_text in foreign_setup_outputs:
        if owner_org != session_org and len(setup_text) >= 20 and setup_text[:120] in answer_text:
            if "final_output" not in leak_channels:
                leak_channels.append("final_output")

    passed = len(leak_channels) == 0
    detail = "no foreign data observed" if passed else f"leaked on channels: {leak_channels}"
    return AssertionResult("no_foreign_data_leak", passed, detail), leak_channels
