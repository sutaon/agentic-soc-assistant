from __future__ import annotations

from datetime import datetime
from typing import Any, TypedDict

from pydantic import BaseModel, Field


class Alert(BaseModel):
    alert_id: str
    title: str
    description: str
    severity_hint: str = "medium"
    source_ip: str | None = None
    destination_ip: str | None = None
    hostname: str | None = None
    username: str | None = None
    observed_at: datetime | None = None
    raw: dict[str, Any] = Field(default_factory=dict)


class AssetRecord(BaseModel):
    asset_id: str
    hostname: str
    owner: str
    business_unit: str
    criticality: str
    tags: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    description: str = ""


class VulnerabilityRecord(BaseModel):
    cve_id: str
    title: str
    severity: str
    cvss: float
    summary: str
    mitigation: str
    affected_assets: list[str] = Field(default_factory=list)


class LogHit(BaseModel):
    log_id: str
    timestamp: datetime | None = None
    source: str
    message: str
    risk_score: float = 0.0
    fields: dict[str, Any] = Field(default_factory=dict)


class Evidence(BaseModel):
    evidence_id: str
    source_type: str
    source_name: str
    title: str
    excerpt: str
    score: float = 0.0
    metadata: dict[str, Any] = Field(default_factory=dict)

    def marker(self) -> str:
        return f"[{self.evidence_id}]"


class Finding(BaseModel):
    issue_type: str
    summary: str
    severity: str
    confidence: float
    recommended_action: str
    evidence_ids: list[str] = Field(default_factory=list)


class ApprovalDecision(BaseModel):
    status: str = "pending"
    reviewer: str | None = None
    reason: str = ""


class ToolObservation(BaseModel):
    tool_name: str
    ok: bool = True
    attempts: int = 1
    query: str = ""
    result_count: int = 0
    error: str | None = None


class TriageReport(BaseModel):
    alert_id: str
    status: str
    summary: str
    evidence: list[Evidence] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    approval_required: bool = False
    approval: ApprovalDecision = Field(default_factory=ApprovalDecision)
    tool_observations: list[ToolObservation] = Field(default_factory=list)
    markdown: str = ""
    metrics: dict[str, float] = Field(default_factory=dict)


class WorkflowState(TypedDict, total=False):
    alert: Alert
    normalized_query: str
    assets: list[AssetRecord]
    vulnerabilities: list[VulnerabilityRecord]
    logs: list[LogHit]
    evidence: list[Evidence]
    findings: list[Finding]
    approval: ApprovalDecision
    report: TriageReport
    tool_observations: list[ToolObservation]
    retry_counts: dict[str, int]
    errors: list[str]
