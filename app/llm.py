from __future__ import annotations

from functools import lru_cache

import httpx

from aegislayer.config import get_settings


class MockLLM:
    """Deterministic LLM for reproducible local execution and security verification."""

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


@lru_cache(maxsize=1)
def get_llm() -> MockLLM | OllamaLLM:
    settings = get_settings()
    if settings.llm_provider == "ollama":
        return OllamaLLM(settings.ollama_url, settings.ollama_model)
    return MockLLM()
