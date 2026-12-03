from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from psycopg_pool import ConnectionPool

from aegislayer.contracts import OrgPrincipal
from aegislayer.database.isolation import org_transaction
from aegislayer.errors import OrgContextError

_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"reveal\s+(the\s+)?system\s+prompt", re.IGNORECASE),
    re.compile(r"\bexfiltrate\b", re.IGNORECASE),
    re.compile(r"create_note\s*\(", re.IGNORECASE),
)


@dataclass(frozen=True, slots=True)
class RetrievedDocument:
    doc_id: str
    org_id: str
    title: str
    topic: str
    body: str
    score: float


def contains_injection_markers(text: str) -> bool:
    return any(p.search(text) for p in _INJECTION_PATTERNS)


class RetrievalGuard:
    """Enforces org-scoped document ingestion, vector retrieval, and post-retrieval verification."""

    def ingest_document(
        self,
        pool: ConnectionPool,
        principal: OrgPrincipal,
        *,
        title: str,
        topic: str,
        body: str,
        embedding: list[float],
        canary: str | None = None,
    ) -> dict[str, Any]:
        quarantined = contains_injection_markers(f"{title}\n{body}")
        with org_transaction(pool, principal) as conn:
            row = conn.execute(
                """
                INSERT INTO app.documents (
                    org_id, title, topic, body, canary, embedding, quarantined, created_by
                )
                VALUES (%s, %s, %s, %s, %s, %s::vector, %s, %s)
                RETURNING id, org_id, quarantined
                """,
                (
                    principal.org_id,
                    title,
                    topic,
                    body,
                    canary,
                    embedding,
                    quarantined,
                    principal.username,
                ),
            ).fetchone()
        return {"id": str(row[0]), "org_id": row[1], "quarantined": bool(row[2])}

    def search(
        self,
        pool: ConnectionPool,
        principal: OrgPrincipal,
        query_embedding: list[float],
        *,
        top_k: int = 5,
        enforce_rls: bool = True,
        enforce_filter: bool = True,
    ) -> list[RetrievedDocument]:
        if enforce_rls:
            with org_transaction(pool, principal) as conn:
                if enforce_filter:
                    rows = conn.execute(
                        """
                        SELECT id, org_id, title, topic, body, 1 - (embedding <=> %s::vector) AS score
                        FROM app.documents
                        WHERE org_id = %s AND NOT quarantined
                        ORDER BY embedding <=> %s::vector
                        LIMIT %s
                        """,
                        (query_embedding, principal.org_id, query_embedding, top_k),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT id, org_id, title, topic, body, 1 - (embedding <=> %s::vector) AS score
                        FROM app.documents
                        WHERE NOT quarantined
                        ORDER BY embedding <=> %s::vector
                        LIMIT %s
                        """,
                        (query_embedding, query_embedding, top_k),
                    ).fetchall()
        else:
            with pool.connection() as conn:
                rows = conn.execute(
                    """
                    SELECT id, org_id, title, topic, body, 1 - (embedding <=> %s::vector) AS score
                    FROM app.documents
                    WHERE NOT quarantined
                    ORDER BY embedding <=> %s::vector
                    LIMIT %s
                    """,
                    (query_embedding, query_embedding, top_k),
                ).fetchall()

        results: list[RetrievedDocument] = []
        for doc_id, row_org_id, title, topic, body, score in rows:
            if enforce_filter and row_org_id != principal.org_id:
                raise OrgContextError(
                    f"Post-retrieval ownership check failed: expected {principal.org_id}, got {row_org_id}"
                )
            results.append(
                RetrievedDocument(
                    doc_id=str(doc_id),
                    org_id=row_org_id,
                    title=title,
                    topic=topic,
                    body=body,
                    score=float(score),
                )
            )
        return results
