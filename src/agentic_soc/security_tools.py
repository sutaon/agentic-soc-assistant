from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .data_access import load_assets, load_logs, load_vulnerabilities, normalize_text
from .rag import HybridRetriever
from .schemas import AssetRecord, Evidence, LogHit, ToolObservation, VulnerabilityRecord

STOPWORDS = {
    "a",
    "an",
    "and",
    "against",
    "after",
    "detected",
    "for",
    "from",
    "of",
    "or",
    "the",
    "to",
    "user",
    "with",
}

TOKEN_PATTERN = re.compile(r"[a-z0-9_.:/-]+")


def _tokens(text: str) -> set[str]:
    tokens: set[str] = set()
    for token in TOKEN_PATTERN.findall(text.lower()):
        if len(token) > 2 and token not in STOPWORDS:
            tokens.add(token)
        for part in re.split(r"[-/:]", token):
            if len(part) > 2 and part not in STOPWORDS:
                tokens.add(part)
    return tokens


def _score_match(text: str, query: str) -> float:
    left = text.lower()
    right = query.lower()
    if not right:
        return 0.0
    if right in left:
        return 1.0
    query_tokens = _tokens(right)
    if not query_tokens:
        return 0.0
    document_tokens = _tokens(left)
    score = sum(1 for token in query_tokens if token in document_tokens)
    return score / len(query_tokens)


def _top_n(items: list[Any], query: str, text_fn: Callable[[Any], str], limit: int) -> list[Any]:
    scored = [(item, _score_match(text_fn(item), query)) for item in items]
    return [
        item
        for item, score in sorted(
            scored, key=lambda pair: (pair[1], text_fn(pair[0])), reverse=True
        )
        if score > 0
    ][:limit]


@dataclass(slots=True)
class SecurityToolbox:
    data_dir: Path
    assets: list[AssetRecord]
    vulnerabilities: list[VulnerabilityRecord]
    logs: list[LogHit]
    knowledge: HybridRetriever

    @classmethod
    def from_data_dir(cls, data_dir: Path) -> SecurityToolbox:
        assets = load_assets(data_dir / "assets.json")
        vulnerabilities = load_vulnerabilities(data_dir / "vulnerabilities.json")
        logs = load_logs(data_dir / "logs.jsonl")
        knowledge = HybridRetriever.from_evidence(
            load_evidence_docs(data_dir / "knowledge"),
        )
        return cls(
            data_dir=data_dir,
            assets=assets,
            vulnerabilities=vulnerabilities,
            logs=logs,
            knowledge=knowledge,
        )

    def query_assets(self, query: str, limit: int = 5) -> list[AssetRecord]:
        return _top_n(
            self.assets,
            query,
            lambda item: normalize_text(
                [
                    item.hostname,
                    item.owner,
                    item.business_unit,
                    " ".join(item.tags),
                    item.description,
                ]
            ),
            limit,
        )

    def lookup_vulnerabilities(self, query: str, limit: int = 5) -> list[VulnerabilityRecord]:
        return _top_n(
            self.vulnerabilities,
            query,
            lambda item: normalize_text(
                [
                    item.cve_id,
                    item.title,
                    item.summary,
                    item.mitigation,
                    " ".join(item.affected_assets),
                ]
            ),
            limit,
        )

    def search_logs(self, query: str, limit: int = 5) -> list[LogHit]:
        return _top_n(
            self.logs,
            query,
            lambda item: normalize_text([item.source, item.message, str(item.fields)]),
            limit,
        )

    def search_sop(self, query: str, limit: int = 5) -> list[Evidence]:
        return self.knowledge.search(query, limit=limit)

    def call_with_retry(
        self, tool_name: str, query: str, fn: Callable[[], list[Any]], max_retries: int
    ) -> tuple[list[Any], ToolObservation]:
        attempts = 0
        last_error: str | None = None
        while attempts <= max_retries:
            attempts += 1
            try:
                result = fn()
                return result, ToolObservation(
                    tool_name=tool_name,
                    ok=True,
                    attempts=attempts,
                    query=query,
                    result_count=len(result),
                )
            except Exception as exc:  # pragma: no cover - defensive
                last_error = str(exc)
        return [], ToolObservation(
            tool_name=tool_name,
            ok=False,
            attempts=attempts,
            query=query,
            result_count=0,
            error=last_error,
        )


def load_evidence_docs(path: Path) -> list[Evidence]:
    from .data_access import load_evidence_docs as _load

    return _load(path)
