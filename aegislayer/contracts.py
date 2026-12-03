from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

Role = Literal["member", "support", "admin"]
AuthSource = Literal["http_jwt", "mcp_jwt", "system_seed"]
BoundaryName = Literal[
    "identity",
    "database",
    "retrieval",
    "cache",
    "memory",
    "tools",
    "egress",
    "logging",
]
DecisionType = Literal["allow", "deny", "redact", "block", "error"]


@dataclass(frozen=True, slots=True)
class OrgPrincipal:
    """Immutable organization identity minted only by verified auth paths."""

    org_id: str
    username: str
    role: Role
    auth_source: AuthSource
    token_id: str
    scopes: tuple[str, ...] = ()
    _verified: bool = field(default=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not self._verified:
            raise ValueError("OrgPrincipal must be created via a verified factory.")
        if not self.org_id or not self.username:
            raise ValueError("org_id and username must be non-empty.")

    @property
    def subject(self) -> str:
        return f"{self.org_id}:{self.username}"

    @classmethod
    def _mint_verified(
        cls,
        *,
        org_id: str,
        username: str,
        role: Role,
        auth_source: AuthSource,
        token_id: str,
        scopes: tuple[str, ...] = (),
    ) -> OrgPrincipal:
        return cls(
            org_id=org_id,
            username=username,
            role=role,
            auth_source=auth_source,
            token_id=token_id,
            scopes=scopes,
            _verified=True,
        )


@dataclass(frozen=True, slots=True)
class TraceEvent:
    """Single telemetry schema shared between Redis operational traces and PostgreSQL audit rows."""

    org_id: str
    request_id: str
    actor_subject: str
    auth_source: AuthSource
    boundary: BoundaryName
    channel: str
    decision: DecisionType
    reason: str = ""
    conversation_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    event_id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "org_id": self.org_id,
            "request_id": self.request_id,
            "conversation_id": self.conversation_id,
            "actor_subject": self.actor_subject,
            "auth_source": self.auth_source,
            "boundary": self.boundary,
            "channel": self.channel,
            "decision": self.decision,
            "reason": self.reason,
            "metadata": self.metadata,
            "timestamp": self.timestamp,
        }


@dataclass(frozen=True, slots=True)
class EgressVerdict:
    blocked: bool
    output: str
    reasons: tuple[str, ...] = ()
    redacted_count: int = 0
    stripped_links: int = 0
