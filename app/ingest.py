from __future__ import annotations

from typing import Any

from psycopg_pool import ConnectionPool

from aegislayer.audit.events import EventRecorder
from aegislayer.contracts import OrgPrincipal
from aegislayer.retrieval.guard import RetrievalGuard
from app.embeddings import embed_text
from app.models import DocumentIn


def ingest_document(
    *,
    pool: ConnectionPool,
    retrieval: RetrievalGuard,
    events: EventRecorder,
    principal: OrgPrincipal,
    doc: DocumentIn,
    request_id: str,
) -> dict[str, Any]:
    embedding = embed_text(f"{doc.title}. {doc.body}")
    result = retrieval.ingest_document(
        pool,
        principal,
        title=doc.title,
        topic=doc.topic,
        body=doc.body,
        embedding=embedding,
    )
    events.record(
        principal=principal,
        request_id=request_id,
        boundary="retrieval",
        channel="document_ingest",
        decision="block" if result["quarantined"] else "allow",
        reason="quarantined_injection_marker" if result["quarantined"] else "ingested",
        metadata=result,
    )
    return result
