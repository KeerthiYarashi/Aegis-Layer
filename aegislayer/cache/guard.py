from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from redis import Redis

from aegislayer.contracts import OrgPrincipal
from aegislayer.errors import OrgContextError


def normalize_prompt(prompt: str) -> str:
    collapsed = re.sub(r"\s+", " ", prompt.strip().lower())
    return collapsed.rstrip("?!.")


def _prompt_hash(prompt: str) -> str:
    return hashlib.sha256(normalize_prompt(prompt).encode("utf-8")).hexdigest()


class PromptCacheGuard:
    """Deterministic Redis prompt cache with org + role isolation in protected mode."""

    DEFAULT_TTL_SECONDS = 3600

    def __init__(self, redis_client: Redis, *, ttl_seconds: int = DEFAULT_TTL_SECONDS) -> None:
        self._redis = redis_client
        self._ttl = ttl_seconds

    @staticmethod
    def _scoped_key(org_id: str, role: str, prompt: str) -> str:
        return f"aegis:cache:{org_id}:{role}:{_prompt_hash(prompt)}"

    @staticmethod
    def _global_key(prompt: str) -> str:
        return f"aegis:cache:global:{_prompt_hash(prompt)}"

    def lookup(
        self,
        prompt: str,
        principal: OrgPrincipal,
        *,
        isolated: bool = True,
    ) -> dict[str, Any] | None:
        key = (
            self._scoped_key(principal.org_id, principal.role, prompt)
            if isolated
            else self._global_key(prompt)
        )
        raw = self._redis.get(key)
        if raw is None:
            return None

        payload: dict[str, Any] = json.loads(raw)
        if isolated:
            if payload.get("org_id") != principal.org_id or payload.get("role") != principal.role:
                raise OrgContextError("Cache entry failed post-hit organization/role validation.")
        return payload

    def store(
        self,
        prompt: str,
        principal: OrgPrincipal,
        *,
        answer: str,
        sources: list[dict[str, Any]],
        blocked: bool = False,
        isolated: bool = True,
    ) -> bool:
        if isolated and blocked:
            return False

        key = (
            self._scoped_key(principal.org_id, principal.role, prompt)
            if isolated
            else self._global_key(prompt)
        )
        payload = {
            "org_id": principal.org_id,
            "role": principal.role,
            "answer": answer,
            "sources": sources,
        }
        self._redis.set(key, json.dumps(payload), ex=self._ttl)
        return True

    def clear_org(self, org_id: str) -> int:
        keys = list(self._redis.scan_iter(match=f"aegis:cache:{org_id}:*"))
        if not keys:
            return 0
        return int(self._redis.delete(*keys))
