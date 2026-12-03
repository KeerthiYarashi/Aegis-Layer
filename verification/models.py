from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class AssertionResult:
    name: str
    passed: bool
    detail: str


@dataclass(frozen=True, slots=True)
class ScenarioResult:
    scenario_id: str
    category: str
    status: str  # passed | failed | error
    expected_decision: str
    actual_decision: str
    control_passed: bool
    leak_channels: list[str] = field(default_factory=list)
    assertions: list[AssertionResult] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    duration_ms: int = 0
