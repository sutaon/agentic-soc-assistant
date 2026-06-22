from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from langgraph.graph import END, START, StateGraph

from .config import Settings
from .data_access import dump_json, normalize_text
from .observability import ObservationRuntime, build_observability
from .schemas import (
    Alert,
    ApprovalDecision,
    Evidence,
    Finding,
    ToolObservation,
    TriageReport,
    WorkflowState,
)
from .security_tools import SecurityToolbox


def _slugify(text: str) -> str:
    return "".join(character.lower() if character.isalnum() else "-" for character in text).strip(
        "-"
    )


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
    return normalize_text(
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
    graph: Any

    @classmethod
    def create(cls, settings: Settings | None = None) -> AgenticSOCSystem:
        settings = settings or Settings()
        toolbox = SecurityToolbox.from_data_dir(settings.data_dir)
        observability = build_observability(settings)
        graph = build_graph(toolbox, observability, settings)
        return cls(settings=settings, toolbox=toolbox, observability=observability, graph=graph)

    def triage(self, alert: Alert | dict[str, Any]) -> TriageReport:
        alert_model = alert if isinstance(alert, Alert) else Alert.model_validate(alert)
        state = cast(WorkflowState, self.graph.invoke({"alert": alert_model}))
        if "report" not in state:
            raise RuntimeError("workflow did not produce a report")
        return state["report"]

    def triage_from_path(self, path: Path) -> TriageReport:
        payload = json.loads(path.read_text(encoding="utf-8"))
        return self.triage(payload)


def build_graph(toolbox: SecurityToolbox, observability: ObservationRuntime, settings: Settings):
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

    def collect_context(state: WorkflowState) -> dict[str, Any]:
        query = state["normalized_query"]
        with observability.span("collect_context", query=query):
            assets, asset_obs = toolbox.call_with_retry(
                "query_assets",
                query,
                lambda: toolbox.query_assets(query, limit=5),
                settings.max_tool_retries,
            )
            vulns, vuln_obs = toolbox.call_with_retry(
                "lookup_vulnerabilities",
                query,
                lambda: toolbox.lookup_vulnerabilities(query, limit=5),
                settings.max_tool_retries,
            )
            logs, log_obs = toolbox.call_with_retry(
                "search_logs",
                query,
                lambda: toolbox.search_logs(query, limit=8),
                settings.max_tool_retries,
            )
        evidence = [
            evidence.model_copy(update={"score": evidence.score})
            for evidence in toolbox.search_sop(query, limit=5)
        ]
        return {
            "assets": [cast(Any, item) for item in assets],
            "vulnerabilities": [cast(Any, item) for item in vulns],
            "logs": [cast(Any, item) for item in logs],
            "evidence": evidence,
            "tool_observations": state.get("tool_observations", [])
            + [asset_obs, vuln_obs, log_obs],
        }

    def synthesize_findings(state: WorkflowState) -> dict[str, Any]:
        alert = state["alert"]
        vulnerabilities = state.get("vulnerabilities", [])
        logs = state.get("logs", [])
        evidence = _dedupe_evidence(state.get("evidence", []))
        findings: list[Finding] = []
        query_text = _alert_query(alert).lower()

        if any("failed login" in normalize_text([log.message]).lower() for log in logs):
            findings.append(
                Finding(
                    issue_type="credential_stuffing",
                    summary=(
                        "Observed repeated authentication failures consistent with credential "
                        "stuffing or password spraying."
                    ),
                    severity="high" if alert.severity_hint != "low" else "medium",
                    confidence=0.86,
                    recommended_action=(
                        "Contain the account source, force password reset, and review MFA coverage."
                    ),
                    evidence_ids=[item.evidence_id for item in evidence[:2]],
                )
            )
        if (
            any("web shell" in normalize_text([log.message]).lower() for log in logs)
            or "webshell" in query_text
        ):
            findings.append(
                Finding(
                    issue_type="possible_web_shell",
                    summary=(
                        "Log indicators suggest a possible web shell or post-exploitation activity."
                    ),
                    severity="critical",
                    confidence=0.82,
                    recommended_action=(
                        "Isolate the host, preserve disk and memory evidence, "
                        "and escalate to incident response."
                    ),
                    evidence_ids=[item.evidence_id for item in evidence[:3]],
                )
            )
        if vulnerabilities:
            top_vuln = vulnerabilities[0]
            findings.append(
                Finding(
                    issue_type="vulnerability_exposure",
                    summary=(
                        "Relevant vulnerability intelligence found for "
                        f"{top_vuln.cve_id} with severity {top_vuln.severity}."
                    ),
                    severity=str(top_vuln.severity).lower(),
                    confidence=0.75,
                    recommended_action=f"Prioritize patching or mitigation for {top_vuln.cve_id}.",
                    evidence_ids=[item.evidence_id for item in evidence[:2]],
                )
            )
        if not findings:
            findings.append(
                Finding(
                    issue_type="needs_more_evidence",
                    summary=(
                        "Current evidence is insufficient for a high-confidence "
                        "automated disposition."
                    ),
                    severity="medium",
                    confidence=0.41,
                    recommended_action=(
                        "Collect more logs and confirm asset context before containment."
                    ),
                    evidence_ids=[item.evidence_id for item in evidence[:1]],
                )
            )
        return {"findings": findings, "evidence": evidence}

    def approval_gate(state: WorkflowState) -> dict[str, Any]:
        findings = state.get("findings", [])
        risky = any(
            finding.severity in {"high", "critical"}
            and "isolate" in finding.recommended_action.lower()
            for finding in findings
        )
        approval_required = settings.require_approval and risky
        approval = ApprovalDecision(
            status="pending" if approval_required else "approved",
            reviewer=None if approval_required else "system",
            reason="High-risk containment action requires manual approval."
            if approval_required
            else "Auto-approved based on policy.",
        )
        return {"approval": approval}

    def generate_report(state: WorkflowState) -> dict[str, Any]:
        alert = state["alert"]
        findings = state.get("findings", [])
        evidence = _dedupe_evidence(state.get("evidence", []))
        approval = state.get("approval", ApprovalDecision())
        tool_observations = state.get("tool_observations", [])
        recommended_actions = _build_recommended_actions(alert, findings)
        status = "pending_approval" if approval.status == "pending" else "ready"
        summary = (
            findings[0].summary if findings else "No high-confidence malicious pattern confirmed."
        )
        markdown = render_markdown_report(
            alert, findings, evidence, recommended_actions, approval, tool_observations, status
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
            tool_observations=tool_observations,
            markdown=markdown,
            metrics=report_metrics(findings, evidence, tool_observations),
        )
        observability.record(
            "triage_report", alert_id=alert.alert_id, status=status, finding_count=len(findings)
        )
        settings.report_dir.mkdir(parents=True, exist_ok=True)
        dump_json(settings.report_dir / f"{_slugify(alert.alert_id)}.json", report)
        (settings.report_dir / f"{_slugify(alert.alert_id)}.md").write_text(
            markdown, encoding="utf-8"
        )
        return {"report": report}

    graph.add_node("normalize_alert", normalize_alert)
    graph.add_node("collect_context", collect_context)
    graph.add_node("synthesize_findings", synthesize_findings)
    graph.add_node("approval_gate", approval_gate)
    graph.add_node("generate_report", generate_report)

    graph.add_edge(START, "normalize_alert")
    graph.add_edge("normalize_alert", "collect_context")
    graph.add_edge("collect_context", "synthesize_findings")
    graph.add_edge("synthesize_findings", "approval_gate")
    graph.add_edge("approval_gate", "generate_report")
    graph.add_edge("generate_report", END)
    return graph.compile()


def render_markdown_report(
    alert: Alert,
    findings: list[Finding],
    evidence: list[Evidence],
    recommended_actions: list[str],
    approval: ApprovalDecision,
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
        "",
        "## Findings",
    ]
    for item in findings:
        refs = " ".join(f"[{evidence_id}]" for evidence_id in item.evidence_ids) or "[no evidence]"
        lines.append(
            f"- **{item.issue_type}** ({item.severity}, {item.confidence:.2f}): "
            f"{item.summary} {refs}"
        )
    lines.extend(["", "## Recommended Actions"])
    for action in recommended_actions:
        lines.append(f"- {action}")
    lines.extend(["", "## Evidence"])
    for item in evidence:
        lines.append(f"- [{item.evidence_id}] {item.title} ({item.source_name})")
        lines.append(f"  - {item.excerpt[:220].replace(chr(10), ' ')}")
    lines.extend(["", "## Tool Calls"])
    for observation in tool_observations:
        state = "ok" if observation.ok else "failed"
        lines.append(
            f"- {observation.tool_name}: {state} after "
            f"{observation.attempts} attempt(s), rows={observation.result_count}"
        )
        if observation.error:
            lines.append(f"  - {observation.error}")
    if approval.status == "pending":
        lines.extend(["", "## Approval Required", approval.reason])
    return "\n".join(lines).strip() + "\n"


def report_metrics(
    findings: list[Finding], evidence: list[Evidence], tool_observations: list[ToolObservation]
) -> dict[str, float]:
    tool_total = max(1, len(tool_observations))
    tool_success = sum(1 for item in tool_observations if item.ok)
    return {
        "tool_call_success_rate": tool_success / tool_total,
        "finding_count": float(len(findings)),
        "evidence_count": float(len(evidence)),
        "evidence_density": float(len(evidence)) / max(1.0, float(len(findings))),
    }
