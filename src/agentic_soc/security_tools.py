from __future__ import annotations

import hashlib
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from .data_access import (
    load_assets,
    load_logs,
    load_threat_intel,
    load_vulnerabilities,
    normalize_text,
)
from .rag import HybridRetriever
from .schemas import (
    AssetRecord,
    Evidence,
    LogHit,
    ThreatIntelRecord,
    ThreatIntelSnapshot,
    ToolObservation,
    VulnerabilityRecord,
)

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
CVE_ID_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
MAX_QUERY_LENGTH = 4_096
MAX_TOOL_RESULTS = 50


def _validate_tool_input(query: str, limit: int) -> str:
    query = query.strip()
    if not query:
        raise ValueError("query must not be empty")
    if len(query) > MAX_QUERY_LENGTH:
        raise ValueError(f"query must not exceed {MAX_QUERY_LENGTH} characters")
    if not 1 <= limit <= MAX_TOOL_RESULTS:
        raise ValueError(f"limit must be between 1 and {MAX_TOOL_RESULTS}")
    return query


def _tokens(text: str) -> set[str]:
    tokens: set[str] = set()
    for token in TOKEN_PATTERN.findall(text.lower()):
        if len(token) > 2 and token not in STOPWORDS:
            tokens.add(token)
        for part in re.split(r"[-/:]", token):
            if len(part) > 2 and part not in STOPWORDS:
                tokens.add(part)
    return tokens


def _cve_ids(text: str) -> set[str]:
    return {match.group(0).upper() for match in CVE_ID_PATTERN.finditer(text)}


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
    threat_intel_snapshot: ThreatIntelSnapshot | None
    logs: list[LogHit]
    knowledge: HybridRetriever

    @classmethod
    def from_data_dir(
        cls,
        data_dir: Path,
        *,
        retrieval_min_score: float = 0.10,
        retrieval_relative_threshold: float = 0.35,
        threat_intel_path: Path | None = None,
    ) -> SecurityToolbox:
        assets = load_assets(data_dir / "assets.json")
        vulnerabilities = load_vulnerabilities(data_dir / "vulnerabilities.json")
        resolved_threat_intel_path = threat_intel_path or data_dir / "threat_intel.json"
        threat_intel_snapshot = (
            load_threat_intel(resolved_threat_intel_path)
            if resolved_threat_intel_path.exists()
            else None
        )
        logs = load_logs(data_dir / "logs.jsonl")
        knowledge = HybridRetriever.from_evidence(
            load_evidence_docs(data_dir / "knowledge"),
            min_score=retrieval_min_score,
            relative_threshold=retrieval_relative_threshold,
        )
        return cls(
            data_dir=data_dir,
            assets=assets,
            vulnerabilities=vulnerabilities,
            threat_intel_snapshot=threat_intel_snapshot,
            logs=logs,
            knowledge=knowledge,
        )

    def query_assets(
        self,
        query: str,
        limit: int = 5,
        *,
        hostname: str | None = None,
        ip: str | None = None,
    ) -> list[AssetRecord]:
        query = _validate_tool_input(query, limit)
        candidates = self.assets
        if hostname:
            candidates = [item for item in candidates if item.hostname == hostname]
        elif ip:
            candidates = [item for item in candidates if ip in item.ips]
        return _top_n(
            candidates,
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

    def lookup_vulnerabilities(
        self,
        query: str,
        limit: int = 5,
        *,
        hostname: str | None = None,
    ) -> list[VulnerabilityRecord]:
        query = _validate_tool_input(query, limit)
        candidates = self.vulnerabilities
        requested_cves = _cve_ids(query)
        if requested_cves:
            candidates = [item for item in candidates if item.cve_id.upper() in requested_cves]
        if hostname:
            candidates = [item for item in candidates if hostname in item.affected_assets]
        return _top_n(
            candidates,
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

    def lookup_threat_intel(
        self,
        query: str,
        limit: int = 5,
    ) -> list[ThreatIntelRecord]:
        query = _validate_tool_input(query, limit)
        if self.threat_intel_snapshot is None:
            return []
        candidates = self.threat_intel_snapshot.records
        requested_cves = _cve_ids(query)
        if requested_cves:
            candidates = [item for item in candidates if item.cve_id.upper() in requested_cves]
        return _top_n(
            candidates,
            query,
            lambda item: normalize_text(
                [
                    item.cve_id,
                    item.vendor_project,
                    item.product,
                    item.vulnerability_name,
                    item.short_description,
                    item.required_action,
                    item.known_ransomware_campaign_use,
                ]
            ),
            limit,
        )

    def search_logs(
        self,
        query: str,
        limit: int = 5,
        *,
        hostname: str | None = None,
        source_ip: str | None = None,
        username: str | None = None,
        observed_at: datetime | None = None,
        window: timedelta = timedelta(hours=1),
    ) -> list[LogHit]:
        query = _validate_tool_input(query, limit)
        candidates = self.logs
        if hostname:
            candidates = [
                item
                for item in candidates
                if item.fields.get("hostname") == hostname
                or hostname.lower() in item.message.lower()
            ]
        if source_ip:
            candidates = [
                item
                for item in candidates
                if item.fields.get("source_ip") is None
                or item.fields.get("source_ip") == source_ip
            ]
        if username:
            candidates = [
                item
                for item in candidates
                if item.fields.get("username") is None
                or item.fields.get("username") == username
            ]
        if observed_at:
            candidates = [
                item
                for item in candidates
                if item.timestamp is not None and abs(item.timestamp - observed_at) <= window
            ]
        return _top_n(
            candidates,
            query,
            lambda item: normalize_text([item.source, item.message, str(item.fields)]),
            limit,
        )

    def search_sop(self, query: str, limit: int = 5) -> list[Evidence]:
        query = _validate_tool_input(query, limit)
        return self.knowledge.search(query, limit=limit)

    def call_with_retry(
        self, tool_name: str, query: str, fn: Callable[[], list[Any]], max_retries: int
    ) -> tuple[list[Any], ToolObservation]:
        if not 0 <= max_retries <= 10:
            raise ValueError("max_retries must be between 0 and 10")
        attempts = 0
        last_error: str | None = None
        execution_id = f"tool-{uuid.uuid4().hex}"
        query_sha256 = hashlib.sha256(query.encode("utf-8")).hexdigest()
        while attempts <= max_retries:
            attempts += 1
            try:
                result = fn()
                return result, ToolObservation(
                    tool_name=tool_name,
                    execution_id=execution_id,
                    ok=True,
                    attempts=attempts,
                    query_sha256=query_sha256,
                    result_count=len(result),
                )
            except Exception as exc:  # pragma: no cover - defensive
                last_error = str(exc)
        return [], ToolObservation(
            tool_name=tool_name,
            execution_id=execution_id,
            ok=False,
            attempts=attempts,
            query_sha256=query_sha256,
            result_count=0,
            error=last_error,
        )


def load_evidence_docs(path: Path) -> list[Evidence]:
    from .data_access import load_evidence_docs as _load

    return _load(path)
