from __future__ import annotations

from datetime import date, datetime
from ipaddress import ip_address
from typing import Any, Literal, TypedDict

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Severity = Literal["low", "medium", "high", "critical"]
FindingDisposition = Literal["confirmed", "active", "rejected", "inconclusive"]
IssueType = Literal[
    "credential_stuffing",
    "possible_web_shell",
    "vulnerability_exposure",
    "needs_more_evidence",
]
ActionType = Literal[
    "monitor",
    "collect_evidence",
    "block_source",
    "reset_credentials",
    "patch_asset",
    "isolate_host",
    "preserve_forensics",
    "escalate",
    "other",
]
ActionRisk = Literal["low", "medium", "high", "critical"]
ToolName = Literal[
    "query_assets",
    "lookup_vulnerabilities",
    "lookup_threat_intel",
    "search_logs",
    "search_sop",
]


class Alert(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    alert_id: str = Field(
        min_length=1,
        max_length=128,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$",
    )
    title: str = Field(min_length=1, max_length=300)
    description: str = Field(min_length=1, max_length=12_000)
    severity_hint: Severity = "medium"
    source_ip: str | None = None
    destination_ip: str | None = None
    hostname: str | None = Field(default=None, max_length=255)
    username: str | None = Field(default=None, max_length=255)
    observed_at: datetime | None = None
    raw: dict[str, Any] = Field(default_factory=dict)

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(ip_address(value))

    @field_validator("observed_at")
    @classmethod
    def validate_observed_at(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.tzinfo is None:
            raise ValueError("observed_at must include a timezone offset")
        return value

    @model_validator(mode="after")
    def validate_raw_payload_size(self) -> Alert:
        if len(str(self.raw)) > 64_000:
            raise ValueError("raw alert payload exceeds 64,000 characters")
        return self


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
    severity: Severity
    cvss: float = Field(ge=0.0, le=10.0)
    summary: str
    mitigation: str
    affected_assets: list[str] = Field(default_factory=list)

    @field_validator("severity", mode="before")
    @classmethod
    def normalize_severity(cls, value: object) -> object:
        if isinstance(value, str):
            aliases = {
                "info": "low",
                "informational": "low",
                "moderate": "medium",
                "severe": "high",
            }
            return aliases.get(value.strip().lower(), value.strip().lower())
        return value


class ThreatIntelRecord(BaseModel):
    cve_id: str = Field(max_length=32, pattern=r"^CVE-\d{4}-\d{4,}$")
    vendor_project: str = Field(max_length=300)
    product: str = Field(max_length=300)
    vulnerability_name: str = Field(max_length=600)
    short_description: str = Field(max_length=6_000)
    required_action: str = Field(max_length=6_000)
    date_added: date
    due_date: date
    known_ransomware_campaign_use: Literal["Known", "Unknown"]
    notes: str = Field(default="", max_length=12_000)
    cwes: list[str] = Field(default_factory=list, max_length=100)


class ThreatIntelSnapshot(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    source_name: Literal["CISA KEV"] = "CISA KEV"
    source_url: str = Field(pattern=r"^https://www\.cisa\.gov/")
    catalog_version: str = Field(max_length=100)
    catalog_released_at: datetime
    fetched_at: datetime
    content_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    records: list[ThreatIntelRecord] = Field(max_length=10_000)
    missing_cve_ids: list[str] = Field(default_factory=list, max_length=10_000)

    @field_validator("catalog_released_at", "fetched_at")
    @classmethod
    def validate_snapshot_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("threat-intelligence timestamps must include a timezone offset")
        return value

    @model_validator(mode="after")
    def validate_unique_records(self) -> ThreatIntelSnapshot:
        cve_ids = [record.cve_id for record in self.records]
        if len(cve_ids) != len(set(cve_ids)):
            raise ValueError("threat-intelligence snapshot contains duplicate CVE records")
        return self


class LogHit(BaseModel):
    log_id: str
    timestamp: datetime | None = None
    source: str
    message: str
    risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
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
    issue_type: IssueType
    summary: str = Field(min_length=1, max_length=2_000)
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    recommended_action: str = Field(min_length=1, max_length=1_000)
    action_type: ActionType = "other"
    action_risk: ActionRisk = "high"
    evidence_ids: list[str] = Field(default_factory=list, max_length=50)
    attack_techniques: list[str] = Field(default_factory=list, max_length=20)
    disposition: FindingDisposition
    alternative_hypothesis: str = Field(default="", max_length=2_000)
    evidence_against_alternative: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("attack_techniques")
    @classmethod
    def validate_attack_techniques(cls, values: list[str]) -> list[str]:
        import re

        pattern = re.compile(r"^T\d{4}(?:\.\d{3})?$")
        invalid = [value for value in values if not pattern.fullmatch(value)]
        if invalid:
            raise ValueError(f"invalid MITRE ATT&CK technique ID(s): {invalid}")
        return list(dict.fromkeys(values))


class ToolPlanStep(BaseModel):
    tool: ToolName
    rationale: str = Field(min_length=1, max_length=500)


class InvestigationPlan(BaseModel):
    hypothesis: str = Field(min_length=1, max_length=1_000)
    steps: list[ToolPlanStep] = Field(min_length=1, max_length=5)

    @model_validator(mode="after")
    def unique_tools(self) -> InvestigationPlan:
        tools = [step.tool for step in self.steps]
        if len(tools) != len(set(tools)):
            raise ValueError("investigation plan contains duplicate tools")
        return self


class ReasoningTrace(BaseModel):
    backend: str
    model: str | None = None
    fallback_used: bool = False
    error: str | None = None
    grounding_violations: list[str] = Field(default_factory=list)


class ApprovalDecision(BaseModel):
    status: str = "pending"
    reviewer: str | None = None
    reason: str = ""


class ToolObservation(BaseModel):
    tool_name: str
    execution_id: str = ""
    ok: bool = True
    attempts: int = 1
    query: str = ""
    query_sha256: str = ""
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
    investigation_plan: InvestigationPlan | None = None
    reasoning: ReasoningTrace | None = None
    tool_observations: list[ToolObservation] = Field(default_factory=list)
    markdown: str = ""
    metrics: dict[str, float] = Field(default_factory=dict)


class WorkflowState(TypedDict, total=False):
    alert: Alert
    normalized_query: str
    investigation_plan: InvestigationPlan
    reasoning: ReasoningTrace
    assets: list[AssetRecord]
    vulnerabilities: list[VulnerabilityRecord]
    threat_intelligence: list[ThreatIntelRecord]
    logs: list[LogHit]
    evidence: list[Evidence]
    findings: list[Finding]
    approval: ApprovalDecision
    report: TriageReport
    tool_observations: list[ToolObservation]
    retry_counts: dict[str, int]
    errors: list[str]
