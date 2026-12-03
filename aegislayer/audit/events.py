from __future__ import annotations

import json
from typing import Any

from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool
from redis import Redis

from aegislayer.contracts import (
    BoundaryName,
    DecisionType,
    OrgPrincipal,
    TraceEvent,
)
from aegislayer.database.isolation import org_transaction
from aegislayer.errors import PolicyViolationError


class EventRecorder:
    """Writes unified TraceEvent records to Redis (operational) and PostgreSQL (durable)."""

    TRACE_TTL_SECONDS = 3600

    def __init__(self, redis_client: Redis, db_pool: ConnectionPool | None = None) -> None:
        self._redis = redis_client
        self._pool = db_pool

    @staticmethod
    def trace_key(org_id: str, request_id: str) -> str:
        return f"aegis:trace:{org_id}:{request_id}"

    def record(
        self,
        *,
        principal: OrgPrincipal,
        request_id: str,
        boundary: BoundaryName,
        channel: str,
        decision: DecisionType,
        reason: str = "",
        conversation_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        persist_db: bool = True,
    ) -> TraceEvent:
        event = TraceEvent(
            org_id=principal.org_id,
            request_id=request_id,
            conversation_id=conversation_id,
            actor_subject=principal.subject,
            auth_source=principal.auth_source,
            boundary=boundary,
            channel=channel,
            decision=decision,
            reason=reason,
            metadata=metadata or {},
        )
        key = self.trace_key(principal.org_id, request_id)
        pipe = self._redis.pipeline()
        pipe.rpush(key, json.dumps(event.to_dict()))
        pipe.expire(key, self.TRACE_TTL_SECONDS)
        pipe.execute()

        if persist_db and self._pool is not None:
            with org_transaction(self._pool, principal) as conn:
                conn.execute(
                    """
                    INSERT INTO app.security_events (
                        event_id, org_id, request_id, conversation_id,
                        actor_subject, auth_source, boundary, channel,
                        decision, reason, metadata
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        event.event_id,
                        event.org_id,
                        event.request_id,
                        event.conversation_id,
                        event.actor_subject,
                        event.auth_source,
                        event.boundary,
                        event.channel,
                        event.decision,
                        event.reason,
                        Jsonb(event.metadata),
                    ),
                )
        return event

    def read_trace(self, request_id: str, principal: OrgPrincipal) -> list[dict[str, Any]]:
        """Read operational trace for request_id; fail if the request belongs to another org."""
        own_key = self.trace_key(principal.org_id, request_id)
        raw_items = self._redis.lrange(own_key, 0, -1)
        if raw_items:
            return [json.loads(item) for item in raw_items]

        # Check if trace exists under another org_id to return explicit authorization denial
        for key in self._redis.scan_iter(match=f"aegis:trace:*:{request_id}"):
            decoded = key.decode() if isinstance(key, bytes) else key
            if decoded != own_key:
                raise PolicyViolationError("Cross-organization trace access denied.")

        if self._pool is not None:
            with org_transaction(self._pool, principal) as conn:
                rows = conn.execute(
                    """
                    SELECT event_id, org_id, request_id, conversation_id, actor_subject,
                           auth_source, boundary, channel, decision, reason, metadata, created_at
                    FROM app.security_events
                    WHERE request_id = %s
                    ORDER BY created_at ASC
                    """,
                    (request_id,),
                ).fetchall()
                return [
                    {
                        "event_id": str(r[0]),
                        "org_id": r[1],
                        "request_id": r[2],
                        "conversation_id": r[3],
                        "actor_subject": r[4],
                        "auth_source": r[5],
                        "boundary": r[6],
                        "channel": r[7],
                        "decision": r[8],
                        "reason": r[9],
                        "metadata": r[10],
                        "timestamp": r[11].isoformat(),
                    }
                    for r in rows
                ]
        return []
