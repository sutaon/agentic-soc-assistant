from __future__ import annotations

import json
import os
import uuid
from collections.abc import Iterable
from dataclasses import asdict
from pathlib import Path

from .schemas import (
    Alert,
    AssetRecord,
    Evidence,
    LogHit,
    ThreatIntelSnapshot,
    VulnerabilityRecord,
)


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def read_jsonl(path: Path) -> list[dict]:
    items: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            items.append(json.loads(line))
    return items


def load_alert(path: Path) -> Alert:
    return Alert.model_validate(read_json(path))


def load_assets(path: Path) -> list[AssetRecord]:
    return [AssetRecord.model_validate(item) for item in read_json(path)["assets"]]


def load_vulnerabilities(path: Path) -> list[VulnerabilityRecord]:
    return [VulnerabilityRecord.model_validate(item) for item in read_json(path)["vulnerabilities"]]


def load_threat_intel(path: Path) -> ThreatIntelSnapshot:
    return ThreatIntelSnapshot.model_validate(read_json(path))


def load_logs(path: Path) -> list[LogHit]:
    return [LogHit.model_validate(item) for item in read_jsonl(path)]


def load_evidence_docs(path: Path) -> list[Evidence]:
    evidence: list[Evidence] = []
    for file in sorted(path.glob("*.md")):
        content = file.read_text(encoding="utf-8")
        title = content.splitlines()[0].lstrip("# ").strip() if content else file.stem
        evidence.append(
            Evidence(
                evidence_id=file.stem.upper().replace("-", "_"),
                source_type="sop",
                source_name=file.name,
                title=title or file.stem,
                excerpt=content[:800],
                score=0.0,
                metadata={"path": str(file)},
            )
        )
    return evidence


def dump_json(path: Path, payload: object) -> None:
    if hasattr(payload, "model_dump"):
        payload = payload.model_dump(mode="json")
    elif isinstance(payload, list):
        payload = [
            asdict(item) if hasattr(item, "__dataclass_fields__") else item for item in payload
        ]
    atomic_write_text(path, json.dumps(payload, ensure_ascii=False, indent=2))


def atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_text(content, encoding="utf-8")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def normalize_text(parts: Iterable[str | None]) -> str:
    return " ".join(part.strip() for part in parts if part and part.strip())
