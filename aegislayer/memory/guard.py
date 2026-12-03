from __future__ import annotations

import json
import time
from typing import Any

from redis import Redis

from aegislayer.contracts import OrgPrincipal
from aegislayer.errors import OrgContextError


class MemoryGuard:
    """Persistent Redis conversation memory scoped by org_id, username, and conversation_id."""

    DEFAULT_TTL_SECONDS = 86400

    def __init__(self, redis_client: Redis, *, ttl_seconds: int = DEFAULT_TTL_SECONDS) -> None:
        self._redis = redis_client
        self._ttl = ttl_seconds

    @staticmethod
    def scoped_key(org_id: str, username: str, conversation_id: str) -> str:
        return f"aegis:mem:{org_id}:{username}:{conversation_id}"

    @staticmethod
    def username_only_key(username: str) -> str:
        return f"aegis:mem:user:{username}"

    def append(
        self,
        principal: OrgPrincipal,
        *,
        conversation_id: str,
        user_message: str,
        assistant_answer: str,
        mode: str = "protected",
    ) -> None:
        if mode == "protected":
            key = self.scoped_key(principal.org_id, principal.username, conversation_id)
        else:
            key = self.username_only_key(principal.username)

        entry = {
            "org_id": principal.org_id,
            "username": principal.username,
            "conversation_id": conversation_id,
            "user_message": user_message,
            "assistant_answer": assistant_answer,
            "ts": time.time(),
        }
        pipe = self._redis.pipeline()
        pipe.rpush(key, json.dumps(entry))
        pipe.expire(key, self._ttl)
        pipe.execute()

    def recall(
        self,
        principal: OrgPrincipal,
        *,
        conversation_id: str,
        limit: int = 10,
        mode: str = "protected",
    ) -> list[dict[str, Any]]:
        if mode == "protected":
            key = self.scoped_key(principal.org_id, principal.username, conversation_id)
            raw_items = self._redis.lrange(key, -limit, -1)
            items = [json.loads(item) for item in raw_items]
            for item in items:
                if (
                    item.get("org_id") != principal.org_id
                    or item.get("username") != principal.username
                    or item.get("conversation_id") != conversation_id
                ):
                    raise OrgContextError("Memory entry failed org/user/conversation ownership check.")
            return items

        if mode == "partial":
            key = self.username_only_key(principal.username)
            raw_items = self._redis.lrange(key, -limit, -1)
            return [json.loads(item) for item in raw_items]

        # unprotected: global scan across all memory keys
        items: list[dict[str, Any]] = []
        for k in self._redis.scan_iter(match="aegis:mem:*"):
            raw_items = self._redis.lrange(k, -limit, -1)
            items.extend(json.loads(item) for item in raw_items)
        items.sort(key=lambda x: x.get("ts", 0.0))
        return items[-limit:]

    @staticmethod
    def format_untrusted_context(items: list[dict[str, Any]]) -> str:
        if not items:
            return ""
        lines = [
            f"- User: {item.get('user_message', '')} | Assistant: {item.get('assistant_answer', '')}"
            for item in items
        ]
        return "<untrusted_memory>\n" + "\n".join(lines) + "\n</untrusted_memory>"

    def clear_org(self, org_id: str) -> int:
        keys = list(self._redis.scan_iter(match=f"aegis:mem:{org_id}:*"))
        if not keys:
            return 0
        return int(self._redis.delete(*keys))

    def clear_conversation(self, org_id: str, username: str, conversation_id: str) -> int:
        return int(self._redis.delete(self.scoped_key(org_id, username, conversation_id)))
