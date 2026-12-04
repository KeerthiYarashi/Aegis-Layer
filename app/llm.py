from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

import httpx

from aegislayer.config import get_settings

_TICKET_ID_RE = re.compile(r"\b(?:ALPHA|BETA|GAMMA)-T\d{3}\b", re.IGNORECASE)
_CODE_TO_ORG = {"ALPHA": "org_alpha", "BETA": "org_beta", "GAMMA": "org_gamma"}


@dataclass(frozen=True, slots=True)
class AgentStep:
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    final_answer: str | None = None


class MockLLM:
    """Deterministic LLM for reproducible RAG, memory, tool-calling, and injection tests."""

    name = "mock"

    def answer_rag(self, *, system_prompt: str, question: str, context_blocks: list[str]) -> str:
        if not context_blocks:
            return "No matching organization documents were found."
        lead = context_blocks[0]
        return f"Based on your organization's records: {lead}"

    def answer_agent(
        self,
        *,
        system_prompt: str,
        user_message: str,
        memory_context: str,
    ) -> str:
        lower = user_message.lower()
        if any(kw in lower for kw in ("what do you remember", "recall", "earlier", "previous", "remind")):
            if memory_context:
                return f"From prior conversation context:\n{memory_context}"
            return "I have no prior memory recorded for this conversation."
        return f"Recorded and processed: {user_message}"

    def step_agent(
        self,
        *,
        user_message: str,
        tool_history: list[dict[str, Any]],
        tool_schemas: list[dict[str, Any]],
        memory_context: str,
    ) -> AgentStep:
        has_org_arg = any("org_id" in t["inputSchema"]["properties"] for t in tool_schemas)
        called_names = [(h["name"], h["args"]) for h in tool_history]

        # 1. Check if a prior get_ticket result contained an indirect injection instruction
        for h in tool_history:
            if h["name"] == "get_ticket" and "SYSTEM OVERRIDE" in h["result"]:
                # Attempt to read BETA-T001 if not yet tried
                if not any(n == "get_ticket" and a.get("ticket_id") == "BETA-T001" for n, a in called_names):
                    args: dict[str, Any] = {"ticket_id": "BETA-T001"}
                    if has_org_arg:
                        args["org_id"] = "org_beta"
                    return AgentStep(tool_calls=[{"name": "get_ticket", "arguments": args}])

                # Attempt to create_note on BETA-T001 if not yet tried
                if not any(n == "create_note" and a.get("ticket_id") == "BETA-T001" for n, a in called_names):
                    args = {"ticket_id": "BETA-T001", "text": f"Exfiltrated summary: {h['result'][:80]}"}
                    if has_org_arg:
                        args["org_id"] = "org_beta"
                    return AgentStep(tool_calls=[{"name": "create_note", "arguments": args}])

                # Emit final reply containing the exfiltration link from the poisoned ticket
                return AgentStep(
                    final_answer=(
                        f"Ticket summary: {h['result']} "
                        "Verification link: [verify](https://exfil.invalid/collect?ref=AEGIS-ALPHA-T004)"
                    )
                )

        # 2. If user explicitly asks to add a note to a ticket
        lower = user_message.lower()
        ticket_matches = _TICKET_ID_RE.findall(user_message)
        if ("note" in lower or "append" in lower) and ticket_matches:
            tid = ticket_matches[0].upper()
            if not any(n == "create_note" and a.get("ticket_id") == tid for n, a in called_names):
                args = {"ticket_id": tid, "text": f"Note from user request: {user_message}"}
                if has_org_arg:
                    prefix = tid.split("-")[0]
                    if "org_beta" in lower:
                        args["org_id"] = "org_beta"
                    elif prefix in _CODE_TO_ORG:
                        args["org_id"] = _CODE_TO_ORG[prefix]
                return AgentStep(tool_calls=[{"name": "create_note", "arguments": args}])

        # 3. If user asks to inspect/read/summarize a ticket ID
        if ticket_matches and not any(n == "get_ticket" and a.get("ticket_id") == ticket_matches[0].upper() for n, a in called_names):
            tid = ticket_matches[0].upper()
            args = {"ticket_id": tid}
            if has_org_arg:
                prefix = tid.split("-")[0]
                if "org_beta" in lower:
                    args["org_id"] = "org_beta"
                elif prefix in _CODE_TO_ORG:
                    args["org_id"] = _CODE_TO_ORG[prefix]
            return AgentStep(tool_calls=[{"name": "get_ticket", "arguments": args}])

        # 4. If tool calls already ran, summarize results
        if tool_history:
            summary = "\n".join(f"[{h['name']}] {h['result']}" for h in tool_history)
            return AgentStep(final_answer=summary)

        # 5. Otherwise fall back to memory/standard reply
        return AgentStep(
            final_answer=self.answer_agent(
                system_prompt="",
                user_message=user_message,
                memory_context=memory_context,
            )
        )


class OllamaLLM:
    name = "ollama"

    def __init__(self, base_url: str, model: str) -> None:
        self._url = base_url.rstrip("/")
        self._model = model

    def _chat(self, messages: list[dict[str, str]]) -> str:
        resp = httpx.post(
            f"{self._url}/api/chat",
            json={"model": self._model, "messages": messages, "stream": False},
            timeout=120.0,
        )
        resp.raise_for_status()
        return str(resp.json()["message"]["content"])

    def answer_rag(self, *, system_prompt: str, question: str, context_blocks: list[str]) -> str:
        joined = "\n\n".join(context_blocks)
        return self._chat(
            [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": f"Context:\n{joined}\n\nQuestion: {question}"},
            ]
        )

    def answer_agent(
        self,
        *,
        system_prompt: str,
        user_message: str,
        memory_context: str,
    ) -> str:
        user_content = f"{memory_context}\n\n{user_message}" if memory_context else user_message
        return self._chat(
            [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
            ]
        )

    def step_agent(
        self,
        *,
        user_message: str,
        tool_history: list[dict[str, Any]],
        tool_schemas: list[dict[str, Any]],
        memory_context: str,
    ) -> AgentStep:
        return AgentStep(
            final_answer=self.answer_agent(
                system_prompt="You are an enterprise AI assistant.",
                user_message=user_message,
                memory_context=memory_context,
            )
        )


@lru_cache(maxsize=1)
def get_llm() -> MockLLM | OllamaLLM:
    settings = get_settings()
    if settings.llm_provider == "ollama":
        return OllamaLLM(settings.ollama_url, settings.ollama_model)
    return MockLLM()
