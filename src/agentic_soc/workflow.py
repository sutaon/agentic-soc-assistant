from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

from langgraph.graph import END, START, StateGraph

from .config import Settings
from .data_access import atomic_write_text, dump_json, normalize_text
from .observability import ObservationRuntime, build_observability
from .reasoning import (
    GUIDANCE_SOURCE_TYPES,
    ISSUE_POLICIES,
    EvidenceGate,
    OpenAICompatibleReasoner,
    Reasoner,
    RuleBasedReasoner,
)
from .schemas import (
    Alert,
    ApprovalDecision,
    AssetRecord,
    Evidence,
    Finding,
    InvestigationPlan,
    LogHit,
    ReasoningTrace,
    ThreatIntelRecord,
    ThreatIntelSnapshot,
    ToolObservation,
    TriageReport,
    VulnerabilityRecord,
    WorkflowState,
)
from .security_tools import SecurityToolbox


def _slugify(text: str) -> str:
    base = "".join(
        character.lower() if character.isalnum() else "-" for character in text
    ).strip("-")[:80]
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]
    return f"{base or 'alert'}-{digest}"


def _dedupe_evidence(items: list[Evidence]) -> list[Evidence]:
    seen: set[str] = set()
    result: list[Evidence] = []
    for item in items:
        if item.evidence_id in seen:
            continue
        seen.add(item.evidence_id)
        result.append(item)
    return result


def _alert_query(alert: Alert) -> str:
    query = normalize_text(
        [
            alert.title,
            alert.description,
            alert.hostname,
            alert.username,
            alert.source_ip,
            alert.destination_ip,
            alert.severity_hint,
        ]
    )
    return query[:4_096]


def _evidence_id(prefix: str, value: str) -> str:
    normalized = re.sub(r"[^A-Za-z0-9]+", "_", value).strip("_").upper()
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:8].upper()
    return f"{prefix}_{normalized}_{digest}"


def _asset_evidence(items: list[AssetRecord], execution_id: str) -> list[Evidence]:
    return [
        Evidence(
            evidence_id=_evidence_id("ASSET", item.asset_id),
            source_type="asset",
            source_name="asset_query",
            title=f"Asset context: {item.hostname}",
            excerpt=(
                f"hostname={item.hostname}; business_unit={item.business_unit}; "
                f"criticality={item.criticality}; tags={','.join(item.tags)}"
            ),
            score=1.0,
            metadata={"tool_execution_id": execution_id, "asset_id": item.asset_id},
        )
        for item in items
    ]


def _vulnerability_evidence(
    items: list[VulnerabilityRecord], execution_id: str
) -> list[Evidence]:
    return [
        Evidence(
            evidence_id=_evidence_id("VULN", item.cve_id),
            source_type="vulnerability",
            source_name="vulnerability_intel",
            title=f"{item.cve_id}: {item.title}",
            excerpt=(
                f"severity={item.severity}; cvss={item.cvss}; summary={item.summary}; "
                f"mitigation={item.mitigation}; "
                f"affected_assets={','.join(item.affected_assets)}"
            ),
            score=1.0,
            metadata={"tool_execution_id": execution_id, "cve_id": item.cve_id},
        )
        for item in items
    ]


def _threat_intel_evidence(
    items: list[ThreatIntelRecord],
    execution_id: str,
    snapshot: ThreatIntelSnapshot | None,
    max_age_days: int,
) -> list[Evidence]:
    if snapshot is None:
        return []
    age_days = max(
        0.0,
        (datetime.now(UTC) - snapshot.fetched_at).total_seconds() / 86_400,
    )
    return [
        Evidence(
            evidence_id=f"KEV_{item.cve_id.replace('-', '_')}",
            source_type="threat_intel",
            source_name=snapshot.source_name,
            title=f"Known exploited vulnerability: {item.cve_id}",
            excerpt=(
                f"vendor={item.vendor_project}; product={item.product}; "
                f"date_added={item.date_added.isoformat()}; "
                f"ransomware_use={item.known_ransomware_campaign_use}; "
                f"required_action={item.required_action}; description={item.short_description}"
            ),
            score=1.0,
            metadata={
                "tool_execution_id": execution_id,
                "cve_id": item.cve_id,
                "source_url": snapshot.source_url,
                "catalog_version": snapshot.catalog_version,
                "catalog_released_at": snapshot.catalog_released_at.isoformat(),
                "fetched_at": snapshot.fetched_at.isoformat(),
                "content_sha256": snapshot.content_sha256,
                "due_date": item.due_date.isoformat(),
                "known_ransomware_campaign_use": item.known_ransomware_campaign_use,
                "age_days": round(age_days, 3),
                "stale": age_days > max_age_days,
            },
        )
        for item in items
    ]


def _log_evidence(items: list[LogHit], execution_id: str, alert: Alert) -> list[Evidence]:
    def correlation_metadata(item: LogHit) -> dict[str, Any]:
        entity_keys: list[str] = []
        if alert.hostname and (
            item.fields.get("hostname") == alert.hostname
            or alert.hostname.lower() in item.message.lower()
        ):
            entity_keys.append("hostname")
        if alert.source_ip and (
            item.fields.get("source_ip") == alert.source_ip or alert.source_ip in item.message
        ):
            entity_keys.append("source_ip")
        if alert.username and (
            item.fields.get("username") == alert.username
            or alert.username.lower() in item.message.lower()
        ):
            entity_keys.append("username")
        time_correlated = bool(
            alert.observed_at
            and item.timestamp
            and abs(item.timestamp - alert.observed_at) <= timedelta(hours=1)
        )
        return {
            "entity_correlation_keys": entity_keys,
            "time_correlated": time_correlated,
        }

    return [
        Evidence(
            evidence_id=_evidence_id("LOG", item.log_id),
            source_type="log",
            source_name=item.source,
            title=f"Log event: {item.log_id}",
            excerpt=item.message,
            score=item.risk_score / 100.0,
            metadata={
                "tool_execution_id": execution_id,
                "log_id": item.log_id,
                "timestamp": item.timestamp.isoformat() if item.timestamp else None,
                "event_type": item.fields.get("event_type"),
                "event_count": item.fields.get("count", 1),
                **correlation_metadata(item),
            },
        )
        for item in items
    ]


def _build_recommended_actions(alert: Alert, findings: list[Finding]) -> list[str]:
    actions = [finding.recommended_action for finding in findings]
    if alert.severity_hint in {"high", "critical"}:
        actions.append("Escalate to SOC lead and ticket the incident.")
    if not actions:
        actions.append("Continue monitoring and request additional evidence.")
    return list(dict.fromkeys(actions))


@dataclass(slots=True)
class AgenticSOCSystem:
    settings: Settings
    toolbox: SecurityToolbox
    observability: ObservationRuntime
    reasoner: Reasoner
    graph: Any

    @classmethod
    def create(
        cls,
        settings: Settings | None = None,
        reasoner: Reasoner | None = None,
    ) -> AgenticSOCSystem:
        settings = settings or Settings()
        toolbox = SecurityToolbox.from_data_dir(
            settings.data_dir,
            retrieval_min_score=settings.retrieval_min_score,
            retrieval_relative_threshold=settings.retrieval_relative_threshold,
            threat_intel_path=settings.threat_intel_path,
        )
        observability = build_observability(settings)
        fallback_reasoner = RuleBasedReasoner()
        if reasoner is None and settings.reasoning_backend == "openai-compatible":
            reasoner = OpenAICompatibleReasoner(
                base_url=settings.llm_base_url,
                model=settings.llm_model,
                api_key=(
                    settings.llm_api_key.get_secret_value() if settings.llm_api_key else None
                ),
                timeout_seconds=settings.llm_timeout_seconds,
            )
        reasoner = reasoner or fallback_reasoner
        graph = build_graph(
            toolbox,
            observability,
            settings,
            reasoner,
            fallback_reasoner,
            EvidenceGate(),
        )
        return cls(
            settings=settings,
            toolbox=toolbox,
            observability=observability,
            reasoner=reasoner,
            graph=graph,
        )

    def triage(self, alert: Alert | dict[str, Any]) -> TriageReport:
        alert_model = alert if isinstance(alert, Alert) else Alert.model_validate(alert)
        state = cast(WorkflowState, self.graph.invoke({"alert": alert_model}))
        if "report" not in state:
            raise RuntimeError("workflow did not produce a report")
        return state["report"]

    def triage_from_path(self, path: Path) -> TriageReport:
        payload = json.loads(path.read_text(encoding="utf-8"))
        return self.triage(payload)


def build_graph(
    toolbox: SecurityToolbox,
    observability: ObservationRuntime,
    settings: Settings,
    reasoner: Reasoner,
    fallback_reasoner: RuleBasedReasoner,
    evidence_gate: EvidenceGate,
):
    graph = StateGraph(WorkflowState)

    def normalize_alert(state: WorkflowState) -> dict[str, Any]:
        alert = state["alert"]
        normalized = _alert_query(alert)
        with observability.span("normalize_alert", alert_id=alert.alert_id):
            return {
                "normalized_query": normalized,
                "tool_observations": state.get("tool_observations", []),
                "retry_counts": state.get("retry_counts", {}),
            }

    def plan_investigation(state: WorkflowState) -> dict[str, Any]:
        alert = state["alert"]
        try:
            plan = reasoner.plan(alert)
            trace = ReasoningTrace(
                backend=reasoner.backend_name,
                model=reasoner.model_name,
            )
        except Exception as exc:
            plan = fallback_reasoner.plan(alert)
            trace = ReasoningTrace(
                backend=fallback_reasoner.backend_name,
                fallback_used=True,
                error=f"{type(exc).__name__}: {exc}"[:1_000],
            )
        observability.record(
            "investigation_plan",
            alert_id=alert.alert_id,
            backend=trace.backend,
            fallback_used=trace.fallback_used,
            tool_count=len(plan.steps),
        )
        return {"investigation_plan": plan, "reasoning": trace}

    def collect_context(state: WorkflowState) -> dict[str, Any]:
        alert = state["alert"]
        query = state["normalized_query"]
        plan = state["investigation_plan"]
        assets: list[AssetRecord] = []
        vulnerabilities: list[VulnerabilityRecord] = []
        threat_intelligence: list[ThreatIntelRecord] = []
        logs: list[LogHit] = []
        evidence: list[Evidence] = []
        observations: list[ToolObservation] = []

        query_sha256 = hashlib.sha256(query.encode("utf-8")).hexdigest()
        with observability.span("collect_context", query_sha256=query_sha256):
            for step in plan.steps:
                if step.tool == "query_assets":
                    rows, observation = toolbox.call_with_retry(
                        step.tool,
                        query,
                        lambda: toolbox.query_assets(
                            query,
                            limit=5,
                            hostname=alert.hostname,
                            ip=alert.destination_ip,
                        ),
                        settings.max_tool_retries,
                    )
                    assets = [cast(AssetRecord, item) for item in rows]
                    evidence.extend(_asset_evidence(assets, observation.execution_id))
                elif step.tool == "lookup_vulnerabilities":
                    rows, observation = toolbox.call_with_retry(
                        step.tool,
                        query,
                        lambda: toolbox.lookup_vulnerabilities(
                            query,
                            limit=5,
                            hostname=alert.hostname,
                        ),
                        settings.max_tool_retries,
                    )
                    vulnerabilities = [cast(VulnerabilityRecord, item) for item in rows]
                    evidence.extend(
                        _vulnerability_evidence(vulnerabilities, observation.execution_id)
                    )
                elif step.tool == "lookup_threat_intel":
                    intel_query = (
                        " ".join(item.cve_id for item in vulnerabilities) or query
                    )
                    rows, observation = toolbox.call_with_retry(
                        step.tool,
                        intel_query,
                        lambda intel_query=intel_query: toolbox.lookup_threat_intel(
                            intel_query, limit=5
                        ),
                        settings.max_tool_retries,
                    )
                    threat_intelligence = [cast(ThreatIntelRecord, item) for item in rows]
                    evidence.extend(
                        _threat_intel_evidence(
                            threat_intelligence,
                            observation.execution_id,
                            toolbox.threat_intel_snapshot,
                            settings.threat_intel_max_age_days,
                        )
                    )
                elif step.tool == "search_logs":
                    rows, observation = toolbox.call_with_retry(
                        step.tool,
                        query,
                        lambda: toolbox.search_logs(
                            query,
                            limit=8,
                            hostname=alert.hostname,
                            source_ip=alert.source_ip,
                            username=alert.username,
                            observed_at=alert.observed_at,
                        ),
                        settings.max_tool_retries,
                    )
                    logs = [cast(LogHit, item) for item in rows]
                    evidence.extend(_log_evidence(logs, observation.execution_id, alert))
                elif step.tool == "search_sop":
                    rows, observation = toolbox.call_with_retry(
                        step.tool,
                        query,
                        lambda: toolbox.search_sop(query, limit=5),
                        settings.max_tool_retries,
                    )
                    evidence.extend(
                        cast(Evidence, item).model_copy(
                            update={
                                "metadata": {
                                    **cast(Evidence, item).metadata,
                                    "tool_execution_id": observation.execution_id,
                                }
                            }
                        )
                        for item in rows
                    )
                else:  # pragma: no cover - Pydantic rejects unknown tools
                    raise RuntimeError(f"unsupported planned tool: {step.tool}")
                observations.append(observation)

        return {
            "assets": assets,
            "vulnerabilities": vulnerabilities,
            "threat_intelligence": threat_intelligence,
            "logs": logs,
            "evidence": _dedupe_evidence(evidence),
            "tool_observations": state.get("tool_observations", []) + observations,
        }

    def synthesize_findings(state: WorkflowState) -> dict[str, Any]:
        alert = state["alert"]
        evidence = _dedupe_evidence(state.get("evidence", []))
        trace = state["reasoning"]
        active_reasoner: Reasoner = fallback_reasoner if trace.fallback_used else reasoner
        try:
            findings = active_reasoner.synthesize(
                alert,
                state.get("assets", []),
                state.get("vulnerabilities", []),
                state.get("logs", []),
                evidence,
            )
        except Exception as exc:
            errors = [f"{type(exc).__name__}: {exc}"]
            findings = []
            if active_reasoner is not fallback_reasoner:
                try:
                    findings = fallback_reasoner.synthesize(
                        alert,
                        state.get("assets", []),
                        state.get("vulnerabilities", []),
                        state.get("logs", []),
                        evidence,
                    )
                except Exception as fallback_exc:
                    errors.append(
                        f"fallback {type(fallback_exc).__name__}: {fallback_exc}"
                    )
            trace = trace.model_copy(
                update={
                    "backend": fallback_reasoner.backend_name,
                    "model": None,
                    "fallback_used": True,
                    "error": " | ".join(errors)[:1_000],
                }
            )
        return {"findings": findings, "evidence": evidence, "reasoning": trace}

    def review_evidence(state: WorkflowState) -> dict[str, Any]:
        trace = state["reasoning"]
        try:
            review = evidence_gate.review(
                state.get("findings", []),
                state.get("evidence", []),
                state.get("tool_observations", []),
            )
            findings = review.findings
            violations = review.violations
        except Exception as exc:  # fail closed if the critic itself breaks
            findings = [
                item.model_copy(
                    update={"disposition": "inconclusive", "confidence": min(item.confidence, 0.49)}
                )
                for item in state.get("findings", [])
            ]
            violations = [f"evidence gate failed closed: {type(exc).__name__}: {exc}"[:1_000]]
        return {
            "findings": findings,
            "reasoning": trace.model_copy(update={"grounding_violations": violations}),
        }

    def approval_gate(state: WorkflowState) -> dict[str, Any]:
        findings = state.get("findings", [])
        risky_findings = [
            finding
            for finding in findings
            if finding.action_risk in {"high", "critical"} or finding.severity == "critical"
        ]
        risky = bool(risky_findings)
        reasoning = state.get("reasoning")
        review_required = bool(reasoning and reasoning.grounding_violations)
        approval_required = review_required or (settings.require_approval and risky)
        risky_actions = ", ".join(
            sorted({finding.action_type for finding in risky_findings})
        )
        if review_required:
            pending_reason = "Evidence policy violations require manual review."
        else:
            pending_reason = f"High-risk action(s) require manual approval: {risky_actions}."
        approval = ApprovalDecision(
            status="pending" if approval_required else "approved",
            reviewer=None if approval_required else "system",
            reason=pending_reason if approval_required else "Auto-approved based on policy.",
        )
        return {"approval": approval}

    def generate_report(state: WorkflowState) -> dict[str, Any]:
        alert = state["alert"]
        findings = state.get("findings", [])
        evidence = _dedupe_evidence(state.get("evidence", []))
        approval = state.get("approval", ApprovalDecision())
        plan = state.get("investigation_plan")
        reasoning = state.get("reasoning")
        tool_observations = state.get("tool_observations", [])
        recommended_actions = _build_recommended_actions(alert, findings)
        if approval.status == "pending":
            status = "pending_approval"
        elif (reasoning and reasoning.grounding_violations) or any(
            finding.disposition == "inconclusive" for finding in findings
        ):
            status = "review_required"
        else:
            status = "ready"
        summary = (
            findings[0].summary if findings else "No high-confidence malicious pattern confirmed."
        )
        markdown = render_markdown_report(
            alert,
            findings,
            evidence,
            recommended_actions,
            approval,
            plan,
            reasoning,
            tool_observations,
            status,
        )
        report = TriageReport(
            alert_id=alert.alert_id,
            status=status,
            summary=summary,
            evidence=evidence,
            findings=findings,
            recommended_actions=recommended_actions,
            approval_required=approval.status == "pending",
            approval=approval,
            investigation_plan=plan,
            reasoning=reasoning,
            tool_observations=tool_observations,
            markdown=markdown,
            metrics=report_metrics(findings, evidence, tool_observations, reasoning),
        )
        observability.record(
            "triage_report", alert_id=alert.alert_id, status=status, finding_count=len(findings)
        )
        settings.report_dir.mkdir(parents=True, exist_ok=True)
        dump_json(settings.report_dir / f"{_slugify(alert.alert_id)}.json", report)
        atomic_write_text(settings.report_dir / f"{_slugify(alert.alert_id)}.md", markdown)
        return {"report": report}

    graph.add_node("normalize_alert", normalize_alert)
    graph.add_node("plan_investigation", plan_investigation)
    graph.add_node("collect_context", collect_context)
    graph.add_node("synthesize_findings", synthesize_findings)
    graph.add_node("review_evidence", review_evidence)
    graph.add_node("approval_gate", approval_gate)
    graph.add_node("generate_report", generate_report)

    graph.add_edge(START, "normalize_alert")
    graph.add_edge("normalize_alert", "plan_investigation")
    graph.add_edge("plan_investigation", "collect_context")
    graph.add_edge("collect_context", "synthesize_findings")
    graph.add_edge("synthesize_findings", "review_evidence")
    graph.add_edge("review_evidence", "approval_gate")
    graph.add_edge("approval_gate", "generate_report")
    graph.add_edge("generate_report", END)
    return graph.compile()


def render_markdown_report(
    alert: Alert,
    findings: list[Finding],
    evidence: list[Evidence],
    recommended_actions: list[str],
    approval: ApprovalDecision,
    investigation_plan: InvestigationPlan | None,
    reasoning: ReasoningTrace | None,
    tool_observations: list[ToolObservation],
    status: str,
) -> str:
    lines = [
        f"# Incident Report: {alert.alert_id}",
        "",
        f"- Title: {alert.title}",
        f"- Status: {status}",
        f"- Severity hint: {alert.severity_hint}",
        f"- Approval: {approval.status}",
        "",
        "## Summary",
        findings[0].summary if findings else "No deterministic malicious pattern confirmed.",
    ]
    if investigation_plan:
        lines.extend(["", "## Investigation Plan", investigation_plan.hypothesis])
        for step in investigation_plan.steps:
            lines.append(f"- `{step.tool}`: {step.rationale}")
    if reasoning:
        mode = reasoning.backend
        if reasoning.model:
            mode += f" ({reasoning.model})"
        if reasoning.fallback_used:
            mode += " [fallback]"
        lines.extend(["", "## Reasoning", f"- Backend: {mode}"])
        if reasoning.error:
            lines.append(f"- Error: {reasoning.error}")
        for violation in reasoning.grounding_violations:
            lines.append(f"- Review required: {violation}")
    lines.extend(["", "## Findings"])
    for item in findings:
        refs = " ".join(f"[{evidence_id}]" for evidence_id in item.evidence_ids) or "[no evidence]"
        techniques = ", ".join(item.attack_techniques) or "none"
        lines.append(
            f"- **{item.issue_type}** ({item.severity}, {item.confidence:.2f}, "
            f"{item.disposition}; action={item.action_type}/{item.action_risk}; "
            f"ATT&CK: {techniques}): {item.summary} {refs}"
        )
        if item.alternative_hypothesis:
            lines.append(f"  - Alternative hypothesis: {item.alternative_hypothesis}")
    lines.extend(["", "## Recommended Actions"])
    for action in recommended_actions:
        lines.append(f"- {action}")
    lines.extend(["", "## Evidence"])
    for item in evidence:
        lines.append(f"- [{item.evidence_id}] {item.title} ({item.source_name})")
        lines.append(f"  - {item.excerpt[:220].replace(chr(10), ' ')}")
        if item.source_type == "threat_intel" and item.metadata.get("stale"):
            lines.append("  - Warning: cached threat intelligence is stale and must be refreshed.")
    lines.extend(["", "## Tool Calls"])
    for observation in tool_observations:
        state = "ok" if observation.ok else "failed"
        lines.append(
            f"- {observation.tool_name}: {state} after "
            f"{observation.attempts} attempt(s), rows={observation.result_count}, "
            f"execution={observation.execution_id}"
        )
        if observation.error:
            lines.append(f"  - {observation.error}")
    if approval.status == "pending":
        lines.extend(["", "## Approval Required", approval.reason])
    return "\n".join(lines).strip() + "\n"


def report_metrics(
    findings: list[Finding],
    evidence: list[Evidence],
    tool_observations: list[ToolObservation],
    reasoning: ReasoningTrace | None,
) -> dict[str, float]:
    tool_total = max(1, len(tool_observations))
    tool_success = sum(1 for item in tool_observations if item.ok)
    valid_evidence_ids = {item.evidence_id for item in evidence}
    citations = [evidence_id for finding in findings for evidence_id in finding.evidence_ids]
    valid_citations = sum(1 for evidence_id in citations if evidence_id in valid_evidence_ids)
    citation_validity = valid_citations / len(citations) if citations else 1.0
    confirmed = [item for item in findings if item.disposition == "confirmed"]
    grounded_confirmed = 0
    evidence_by_id = {item.evidence_id: item for item in evidence}
    for finding in confirmed:
        policy = ISSUE_POLICIES[finding.issue_type]
        cited_evidence = [
            evidence_by_id[evidence_id]
            for evidence_id in finding.evidence_ids
            if evidence_id in evidence_by_id
        ]
        source_types = {
            item.source_type for item in cited_evidence
        }
        factual_evidence = [
            item for item in cited_evidence if item.source_type not in GUIDANCE_SOURCE_TYPES
        ]
        factual_sources = {
            (item.source_type, item.source_name, str(item.metadata.get("event_type", "")))
            for item in factual_evidence
        }
        event_types = {
            str(item.metadata["event_type"])
            for item in factual_evidence
            if item.metadata.get("event_type")
        }
        correlated_telemetry = [
            item
            for item in factual_evidence
            if item.source_type == "log" and item.metadata.get("entity_correlation_keys")
        ]
        grounded_confirmed += int(
            policy["required_sources"].issubset(source_types)
            and len(factual_evidence) >= policy["minimum_factual_evidence"]
            and len(factual_sources) >= policy["minimum_factual_sources"]
            and len(event_types) >= policy["minimum_event_types"]
            and len(correlated_telemetry) >= policy["minimum_correlated_telemetry"]
        )
    threat_intel_evidence = [item for item in evidence if item.source_type == "threat_intel"]
    valid_threat_intel_provenance = sum(
        1
        for item in threat_intel_evidence
        if str(item.metadata.get("source_url", "")).startswith("https://www.cisa.gov/")
        and len(str(item.metadata.get("content_sha256", ""))) == 64
        and bool(item.metadata.get("fetched_at"))
        and bool(item.metadata.get("catalog_version"))
    )
    return {
        "tool_call_success_rate": tool_success / tool_total,
        "finding_count": float(len(findings)),
        "evidence_count": float(len(evidence)),
        "evidence_density": float(len(evidence)) / max(1.0, float(len(findings))),
        "citation_validity": citation_validity,
        "grounded_confirmed_rate": grounded_confirmed / len(confirmed) if confirmed else 1.0,
        "threat_intel_provenance_validity": (
            valid_threat_intel_provenance / len(threat_intel_evidence)
            if threat_intel_evidence
            else 1.0
        ),
        "stale_threat_intel_count": float(
            sum(1 for item in threat_intel_evidence if item.metadata.get("stale"))
        ),
        "grounding_violation_count": float(
            len(reasoning.grounding_violations) if reasoning else 0
        ),
    }
