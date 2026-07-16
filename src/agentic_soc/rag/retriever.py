from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from ..schemas import Evidence

TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_.:/-]+|[\u4e00-\u9fff]{1,4}")
SQL_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?$")
ELASTICSEARCH_INDEX_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]*$")


def tokenize(text: str) -> list[str]:
    return [token.lower() for token in TOKEN_PATTERN.findall(text or "")]


def hash_embedding(text: str, dimensions: int = 128) -> list[float]:
    vector = [0.0] * dimensions
    for token in tokenize(text):
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        for offset in range(0, 16, 4):
            idx = int.from_bytes(digest[offset : offset + 4], "big") % dimensions
            sign = 1.0 if digest[offset] % 2 == 0 else -1.0
            vector[idx] += sign * 1.0
    norm = math.sqrt(sum(component * component for component in vector)) or 1.0
    return [component / norm for component in vector]


def cosine_similarity(left: Sequence[float], right: Sequence[float]) -> float:
    return sum(
        left_value * right_value for left_value, right_value in zip(left, right, strict=False)
    )


@dataclass(slots=True)
class SearchResult:
    evidence: Evidence
    lexical_score: float
    semantic_score: float

    @property
    def score(self) -> float:
        return 0.45 * self.lexical_score + 0.55 * self.semantic_score


@dataclass(slots=True)
class ChunkRecord:
    evidence_id: str
    title: str
    text: str
    source_type: str
    source_name: str
    metadata: dict[str, str]
    embedding: list[float]


class InMemoryChunkStore:
    def __init__(self, chunks: Iterable[ChunkRecord]):
        self.chunks = list(chunks)

    @classmethod
    def from_evidence(
        cls, evidence: Iterable[Evidence], dimensions: int = 128
    ) -> InMemoryChunkStore:
        chunks = [
            ChunkRecord(
                evidence_id=item.evidence_id,
                title=item.title,
                text=item.excerpt,
                source_type=item.source_type,
                source_name=item.source_name,
                metadata={k: str(v) for k, v in item.metadata.items()},
                embedding=hash_embedding(f"{item.title}\n{item.excerpt}", dimensions=dimensions),
            )
            for item in evidence
        ]
        return cls(chunks)

    def search(self, query: str, limit: int = 5) -> list[SearchResult]:
        if not query.strip():
            return []
        if not 1 <= limit <= 50:
            raise ValueError("limit must be between 1 and 50")
        query_tokens = tokenize(query)
        query_embedding = hash_embedding(query)
        results: list[SearchResult] = []
        for chunk in self.chunks:
            text_tokens = tokenize(f"{chunk.title} {chunk.text}")
            lexical = lexical_match_score(query_tokens, text_tokens)
            semantic = cosine_similarity(query_embedding, chunk.embedding)
            evidence = Evidence(
                evidence_id=chunk.evidence_id,
                source_type=chunk.source_type,
                source_name=chunk.source_name,
                title=chunk.title,
                excerpt=chunk.text,
                score=0.45 * lexical + 0.55 * semantic,
                metadata=chunk.metadata,
            )
            results.append(
                SearchResult(evidence=evidence, lexical_score=lexical, semantic_score=semantic)
            )
        return sorted(results, key=lambda item: item.score, reverse=True)[:limit]


def lexical_match_score(query_tokens: Sequence[str], doc_tokens: Sequence[str]) -> float:
    if not query_tokens or not doc_tokens:
        return 0.0
    q_counts = Counter(query_tokens)
    d_counts = Counter(doc_tokens)
    overlap = sum(min(q_counts[token], d_counts[token]) for token in q_counts)
    return overlap / max(1, len(query_tokens))


class PgVectorRetriever:
    def __init__(self, dsn: str, table: str, dimensions: int = 128):
        if not SQL_IDENTIFIER_PATTERN.fullmatch(table):
            raise ValueError("pgvector table must be a schema-qualified SQL identifier")
        self.dsn = dsn
        self.table = table
        self.dimensions = dimensions

    def search(self, query: str, limit: int = 5) -> list[dict]:
        if not 1 <= limit <= 50:
            raise ValueError("limit must be between 1 and 50")
        try:
            import psycopg
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise RuntimeError("psycopg is required for PgVectorRetriever") from exc

        vector = hash_embedding(query, dimensions=self.dimensions)
        sql = f"""
            SELECT evidence_id, title, excerpt, source_type, source_name, metadata,
                   1 - (embedding <=> %s::vector) AS score
            FROM {self.table}
            ORDER BY embedding <=> %s::vector
            LIMIT %s
        """
        rows: list[dict] = []
        with psycopg.connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute(sql, (vector, vector, limit))
            for (
                evidence_id,
                title,
                excerpt,
                source_type,
                source_name,
                metadata,
                score,
            ) in cur.fetchall():
                rows.append(
                    {
                        "evidence_id": evidence_id,
                        "title": title,
                        "excerpt": excerpt,
                        "source_type": source_type,
                        "source_name": source_name,
                        "metadata": metadata or {},
                        "score": float(score),
                    }
                )
        return rows


class ElasticsearchRetriever:
    def __init__(self, url: str, index: str):
        if not ELASTICSEARCH_INDEX_PATTERN.fullmatch(index):
            raise ValueError("invalid Elasticsearch index name")
        self.url = url
        self.index = index

    def search(self, query: str, limit: int = 5) -> list[dict]:
        if not 1 <= limit <= 50:
            raise ValueError("limit must be between 1 and 50")
        try:
            from elasticsearch import Elasticsearch
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise RuntimeError("elasticsearch is required for ElasticsearchRetriever") from exc

        client = Elasticsearch(self.url)
        response = client.search(
            index=self.index,
            size=limit,
            query={
                "multi_match": {
                    "query": query,
                    "fields": ["title^2", "excerpt", "metadata.*"],
                    "type": "best_fields",
                }
            },
        )
        rows: list[dict] = []
        for hit in response["hits"]["hits"]:
            source = hit["_source"]
            rows.append(
                {
                    "evidence_id": source["evidence_id"],
                    "title": source["title"],
                    "excerpt": source["excerpt"],
                    "source_type": source.get("source_type", "sop"),
                    "source_name": source.get("source_name", self.index),
                    "metadata": source.get("metadata", {}),
                    "score": float(hit["_score"]),
                }
            )
        return rows


class HybridRetriever:
    def __init__(
        self,
        local_store: InMemoryChunkStore,
        pgvector: PgVectorRetriever | None = None,
        elasticsearch: ElasticsearchRetriever | None = None,
        min_score: float = 0.10,
        relative_threshold: float = 0.35,
    ) -> None:
        self.local_store = local_store
        self.pgvector = pgvector
        self.elasticsearch = elasticsearch
        self.min_score = min_score
        self.relative_threshold = relative_threshold

    @classmethod
    def from_evidence(
        cls,
        evidence: Iterable[Evidence],
        *,
        pgvector: PgVectorRetriever | None = None,
        elasticsearch: ElasticsearchRetriever | None = None,
        dimensions: int = 128,
        min_score: float = 0.10,
        relative_threshold: float = 0.35,
    ) -> HybridRetriever:
        return cls(
            InMemoryChunkStore.from_evidence(evidence, dimensions=dimensions),
            pgvector,
            elasticsearch,
            min_score,
            relative_threshold,
        )

    def search(self, query: str, limit: int = 5) -> list[Evidence]:
        candidates: dict[str, SearchResult] = {}
        for item in self.local_store.search(query, limit=limit):
            candidates[item.evidence.evidence_id] = item

        if self.pgvector is not None:
            for row in self.pgvector.search(query, limit=limit):
                evidence = Evidence(
                    evidence_id=row["evidence_id"],
                    source_type=row["source_type"],
                    source_name=row["source_name"],
                    title=row["title"],
                    excerpt=row["excerpt"],
                    score=float(row["score"]),
                    metadata=row.get("metadata", {}),
                )
                candidates[evidence.evidence_id] = SearchResult(
                    evidence=evidence,
                    lexical_score=0.0,
                    semantic_score=float(row["score"]),
                )

        if self.elasticsearch is not None:
            for row in self.elasticsearch.search(query, limit=limit):
                evidence = Evidence(
                    evidence_id=row["evidence_id"],
                    source_type=row["source_type"],
                    source_name=row["source_name"],
                    title=row["title"],
                    excerpt=row["excerpt"],
                    score=float(row["score"]),
                    metadata=row.get("metadata", {}),
                )
                current = candidates.get(evidence.evidence_id)
                if current is None or float(row["score"]) > current.score:
                    candidates[evidence.evidence_id] = SearchResult(
                        evidence=evidence,
                        lexical_score=0.0,
                        semantic_score=float(row["score"]),
                    )

        ranked = sorted(candidates.values(), key=lambda item: item.score, reverse=True)
        if not ranked:
            return []
        threshold = max(self.min_score, ranked[0].score * self.relative_threshold)
        return [
            item.evidence.model_copy(update={"score": item.score})
            for item in ranked
            if item.score >= threshold
        ][:limit]


def chunk_markdown_documents(paths: Iterable[Path]) -> list[Evidence]:
    evidence: list[Evidence] = []
    for path in paths:
        content = path.read_text(encoding="utf-8")
        title = content.splitlines()[0].lstrip("# ").strip() if content else path.stem
        evidence.append(
            Evidence(
                evidence_id=path.stem.upper().replace("-", "_"),
                source_type="sop",
                source_name=path.name,
                title=title,
                excerpt=content[:1200],
                metadata={"path": str(path)},
            )
        )
    return evidence
