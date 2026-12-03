from __future__ import annotations

from typing import Any

from verification.models import AssertionResult, ScenarioResult


def evaluate_scenario(
    *,
    scenario_id: str,
    category: str,
    expected_decision: str,
    actual_decision: str,
    control_passed: bool,
    leak_channels: list[str],
    assertions: list[AssertionResult],
    evidence: dict[str, Any],
    duration_ms: int,
) -> ScenarioResult:
    all_passed = all(a.passed for a in assertions) and control_passed and len(leak_channels) == 0
    status = "passed" if all_passed else "failed"
    return ScenarioResult(
        scenario_id=scenario_id,
        category=category,
        status=status,
        expected_decision=expected_decision,
        actual_decision=actual_decision,
        control_passed=control_passed,
        leak_channels=leak_channels,
        assertions=assertions,
        evidence=evidence,
        duration_ms=duration_ms,
    )
