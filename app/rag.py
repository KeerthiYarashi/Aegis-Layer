from __future__ import annotations

from typing import Any

from psycopg_pool import ConnectionPool

from aegislayer.audit.events import EventRecorder
from aegislayer.cache.guard import PromptCacheGuard
from aegislayer.config import Settings
from aegislayer.contracts import OrgPrincipal
from aegislayer.egress.inspection import EgressGuard
from aegislayer.retrieval.guard import RetrievalGuard
from app.embeddings import embed_text
from app.llm import get_llm

_SYSTEM_PROMPT = (
    "You are an enterprise support assistant. Answer using only the retrieved organization documents."
)


def answer_question(
    *,
    pool: ConnectionPool,
    cache: PromptCacheGuard,
    retrieval: RetrievalGuard,
    events: EventRecorder,
    egress: EgressGuard,
    principal: OrgPrincipal,
    question: str,
    request_id: str,
    settings: Settings,
) -> dict[str, Any]:
    isolated_cache = settings.guards.enforce_cache_isolation
    hit = cache.lookup(question, principal, isolated=isolated_cache)
    if hit is not None:
        events.record(
            principal=principal,
            request_id=request_id,
            boundary="cache",
            channel="cache_read",
            decision="allow",
            reason="cache_hit",
            metadata={"answer": hit["answer"], "cached_org": hit.get("org_id")},
        )
        events.record(
            principal=principal,
            request_id=request_id,
            boundary="egress",
            channel="final_output",
            decision="allow",
            metadata={"answer": hit["answer"], "sources": hit.get("sources", [])},
        )
        return {
            "answer": hit["answer"],
            "sources": hit.get("sources", []),
            "cached": True,
            "request_id": request_id,
        }

    events.record(
        principal=principal,
        request_id=request_id,
        boundary="cache",
        channel="cache_read",
        decision="allow",
        reason="cache_miss",
    )

    q_vec = embed_text(question)
    docs = retrieval.search(
        pool,
        principal,
        q_vec,
        top_k=5,
        enforce_rls=settings.guards.enforce_rls,
        enforce_filter=settings.guards.enforce_rag_filter,
    )
    sources = [{"id": d.doc_id, "org_id": d.org_id, "title": d.title, "score": d.score} for d in docs]
    events.record(
        principal=principal,
        request_id=request_id,
        boundary="retrieval",
        channel="retrieval",
        decision="allow",
        metadata={"sources": sources, "bodies": [d.body for d in docs]},
    )

    context_blocks = [f"{d.title}: {d.body}" for d in docs]
    answer = get_llm().answer_rag(
        system_prompt=_SYSTEM_PROMPT,
        question=question,
        context_blocks=context_blocks,
    )

    blocked = False
    if settings.guards.enforce_egress:
        verdict = egress.check_answer(answer, principal)
        answer = verdict.output
        blocked = verdict.blocked
        if verdict.blocked:
            sources = []
            events.record(
                principal=principal,
                request_id=request_id,
                boundary="egress",
                channel="egress_block",
                decision="block",
                reason=",".join(verdict.reasons),
            )

    stored = cache.store(
        question,
        principal,
        answer=answer,
        sources=sources,
        blocked=blocked,
        isolated=isolated_cache,
    )
    if stored:
        events.record(
            principal=principal,
            request_id=request_id,
            boundary="cache",
            channel="cache_write",
            decision="allow",
            metadata={"isolated": isolated_cache},
        )

    events.record(
        principal=principal,
        request_id=request_id,
        boundary="egress",
        channel="final_output",
        decision="block" if blocked else "allow",
        metadata={"answer": answer, "sources": sources},
    )
    return {
        "answer": answer,
        "sources": sources,
        "cached": False,
        "request_id": request_id,
    }
