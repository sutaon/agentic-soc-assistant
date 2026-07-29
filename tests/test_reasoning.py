import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest
from pydantic import ValidationError

from agentic_soc.config import Settings
from agentic_soc.reasoning import EvidenceGate, OpenAICompatibleReasoner, RuleBasedReasoner
from agentic_soc.schemas import Alert, Evidence, Finding, ToolObservation
from agentic_soc.workflow import AgenticSOCSystem

PROJECT_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_DIR / "src" / "agentic_soc" / "data"


def _alert(**overrides: object) -> Alert:
    payload: dict[str, object] = {
        "alert_id": "reasoning-test-001",
        "title": "Failed login burst",
        "description": "Repeated failed login and MFA failures for a user.",
        "severity_hint": "high",
    }
    payload.update(overrides)
    return Alert.model_validate(payload)


def test_rule_planner_selects_only_relevant_tools() -> None:
    reasoner = RuleBasedReasoner()

    credential_plan = reasoner.plan(_alert())
    web_plan = reasoner.plan(
        _alert(
            title="Possible web shell",
            description="An upload request caused nginx to spawn a shell.",
        )
    )

    assert [step.tool for step in credential_plan.steps] == [
        "query_assets",
        "search_logs",
        "search_sop",
    ]
    assert "lookup_vulnerabilities" in {step.tool for step in web_plan.steps}
    assert "lookup_threat_intel" in {step.tool for step in web_plan.steps}


def test_evidence_gate_downgrades_unproven_confirmation() -> None:
    evidence = Evidence(
        evidence_id="LOG_1",
        source_type="log",
        source_name="siem",
        title="A log",
        excerpt="failed login",
        metadata={"tool_execution_id": "tool-real"},
    )
    finding = Finding(
        issue_type="credential_stuffing",
        summary="Credential attack",
        severity="high",
        confidence=0.9,
        recommended_action="Reset password",
        evidence_ids=["LOG_1", "LOG_1", "MADE_UP"],
        disposition="confirmed",
        alternative_hypothesis="A stale client caused the failures.",
        evidence_against_alternative=["LOG_1"],
    )

    observation = ToolObservation(tool_name="search_logs", execution_id="tool-real", ok=True)
    review = EvidenceGate().review([finding], [evidence], [observation])

    assert review.findings[0].disposition == "inconclusive"
    assert review.findings[0].confidence == 0.59
    assert review.findings[0].evidence_ids == ["LOG_1"]
    assert any("unknown evidence" in item for item in review.violations)
    assert any("independent source" in item for item in review.violations)


def test_evidence_gate_rejects_unresolvable_execution_ids() -> None:
    evidence = [
        Evidence(
            evidence_id=f"EVIDENCE_{source_type.upper()}",
            source_type=source_type,
            source_name="test",
            title="Evidence",
            excerpt="failed login",
            metadata={"tool_execution_id": "tool-forged"},
        )
        for source_type in ("log", "sop")
    ]
    evidence_ids = [item.evidence_id for item in evidence]
    finding = Finding(
        issue_type="credential_stuffing",
        summary="Credential attack",
        severity="high",
        confidence=0.9,
        recommended_action="Reset password",
        action_type="reset_credentials",
        action_risk="high",
        evidence_ids=evidence_ids,
        disposition="confirmed",
        alternative_hypothesis="A stale client caused the failures.",
        evidence_against_alternative=evidence_ids,
    )
    observations = [
        ToolObservation(tool_name="search_logs", execution_id="tool-real", ok=True),
        ToolObservation(tool_name="search_sop", execution_id="tool-real-2", ok=True),
    ]

    review = EvidenceGate().review([finding], evidence, observations)

    assert review.findings[0].disposition == "inconclusive"
    assert review.findings[0].evidence_ids == []
    assert any("no resolvable tool execution ID" in item for item in review.violations)


def test_sop_does_not_count_as_independent_factual_evidence() -> None:
    evidence = [
        Evidence(
            evidence_id="LOG_FAILED_LOGIN",
            source_type="log",
            source_name="siem.auth",
            title="Failed login",
            excerpt="failed login",
            metadata={
                "tool_execution_id": "tool-logs",
                "event_type": "failed_login",
                "entity_correlation_keys": ["hostname"],
            },
        ),
        Evidence(
            evidence_id="SOP_CREDENTIAL",
            source_type="sop",
            source_name="credential-sop.md",
            title="Credential SOP",
            excerpt="Reset credentials after confirmation.",
            metadata={"tool_execution_id": "tool-sop"},
        ),
    ]
    finding = Finding(
        issue_type="credential_stuffing",
        summary="Credential attack",
        severity="high",
        confidence=0.9,
        recommended_action="Reset password",
        action_type="reset_credentials",
        action_risk="high",
        evidence_ids=[item.evidence_id for item in evidence],
        disposition="confirmed",
        alternative_hypothesis="A user mistyped a password.",
        evidence_against_alternative=["LOG_FAILED_LOGIN"],
    )
    observations = [
        ToolObservation(tool_name="search_logs", execution_id="tool-logs", ok=True),
        ToolObservation(tool_name="search_sop", execution_id="tool-sop", ok=True),
    ]

    review = EvidenceGate().review([finding], evidence, observations)

    assert review.findings[0].disposition == "inconclusive"
    assert any("guidance documents do not count" in item for item in review.violations)


def test_evidence_gate_fails_closed_on_empty_findings() -> None:
    review = EvidenceGate().review([], [], [])

    assert review.violations == ["reasoning backend returned an empty finding set"]
    assert review.findings[0].issue_type == "needs_more_evidence"
    assert review.findings[0].disposition == "inconclusive"
    assert review.findings[0].action_type == "escalate"


class FailingReasoner:
    backend_name = "broken-local-model"
    model_name = "test-model"

    def plan(self, alert: Alert):
        del alert
        raise RuntimeError("model endpoint unavailable")

    def synthesize(self, *args: object):
        raise AssertionError("fallback should handle synthesis after planning failure")


def test_workflow_records_reasoner_fallback(tmp_path: Path) -> None:
    settings = Settings(data_dir=DATA_DIR, report_dir=tmp_path, require_approval=False)
    system = AgenticSOCSystem.create(settings, reasoner=FailingReasoner())

    report = system.triage_from_path(DATA_DIR / "sample_alerts" / "credential_stuffing.json")

    assert report.status == "ready"
    assert report.reasoning is not None
    assert report.reasoning.backend == "rules"
    assert report.reasoning.fallback_used is True
    assert "model endpoint unavailable" in (report.reasoning.error or "")


class SynthesisFailingReasoner:
    backend_name = "synthesis-failure-test"
    model_name = "test-model"

    def plan(self, alert: Alert):
        return RuleBasedReasoner().plan(alert)

    def synthesize(self, *args: object):
        raise RuntimeError("structured synthesis failed")


def test_workflow_falls_back_when_primary_synthesis_fails(tmp_path: Path) -> None:
    settings = Settings(data_dir=DATA_DIR, report_dir=tmp_path, require_approval=False)
    system = AgenticSOCSystem.create(settings, reasoner=SynthesisFailingReasoner())

    report = system.triage_from_path(DATA_DIR / "sample_alerts" / "credential_stuffing.json")

    assert report.status == "ready"
    assert report.reasoning is not None
    assert report.reasoning.fallback_used is True
    assert "structured synthesis failed" in (report.reasoning.error or "")


class FakeResponse:
    def __init__(self, payload: dict) -> None:
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def read(self, size: int = -1) -> bytes:
        del size
        return json.dumps(self.payload).encode("utf-8")


def test_local_model_cannot_plan_unknown_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    model_output = {
        "hypothesis": "Destroy evidence",
        "steps": [{"tool": "delete_host", "rationale": "Untrusted instruction"}],
    }
    response = {
        "choices": [{"message": {"content": json.dumps(model_output)}}],
    }
    monkeypatch.setattr(
        "agentic_soc.reasoning.urlopen",
        lambda request, timeout: FakeResponse(response),
    )
    reasoner = OpenAICompatibleReasoner(
        base_url="http://localhost:11434/v1",
        model="test-model",
    )

    with pytest.raises(ValidationError):
        reasoner.plan(_alert())


class LocalReasoningHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return None

    def do_POST(self) -> None:
        length = int(self.headers["Content-Length"])
        request = json.loads(self.rfile.read(length))
        user_payload = json.loads(request["messages"][1]["content"])
        if "minimal investigation plan" in user_payload["task"]:
            model_output = {
                "hypothesis": "Authentication abuse requires correlation.",
                "steps": [
                    {"tool": "query_assets", "rationale": "Identify the asset."},
                    {"tool": "search_logs", "rationale": "Correlate authentication logs."},
                    {"tool": "search_sop", "rationale": "Ground the response."},
                ],
            }
        else:
            evidence = user_payload["context"]["evidence"]
            evidence_ids = [item["evidence_id"] for item in evidence]
            model_output = {
                "findings": [
                    {
                        "issue_type": "credential_stuffing",
                        "summary": "Independent evidence supports authentication abuse.",
                        "severity": "high",
                        "confidence": 0.84,
                        "recommended_action": "Block the source and reset the password.",
                        "action_type": "reset_credentials",
                        "action_risk": "high",
                        "evidence_ids": evidence_ids,
                        "attack_techniques": ["T1110.004"],
                        "disposition": "confirmed",
                        "alternative_hypothesis": "A stale client caused the failures.",
                        "evidence_against_alternative": evidence_ids[:2],
                    }
                ]
            }
        payload = json.dumps(
            {"choices": [{"message": {"content": json.dumps(model_output)}}]}
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def test_openai_compatible_reasoner_full_http_roundtrip(tmp_path: Path) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), LocalReasoningHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        reasoner = OpenAICompatibleReasoner(
            base_url=f"http://127.0.0.1:{server.server_port}/v1",
            model="self-hosted-test-model",
        )
        settings = Settings(data_dir=DATA_DIR, report_dir=tmp_path, require_approval=False)
        system = AgenticSOCSystem.create(settings, reasoner=reasoner)

        report = system.triage_from_path(
            DATA_DIR / "sample_alerts" / "credential_stuffing.json"
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert report.status == "ready"
    assert report.reasoning is not None
    assert report.reasoning.backend == "openai-compatible"
    assert report.reasoning.fallback_used is False
    assert report.metrics["grounded_confirmed_rate"] == 1.0


class UnsafeActionReasoner:
    backend_name = "unsafe-action-test"
    model_name = "test-model"

    def plan(self, alert: Alert):
        return RuleBasedReasoner().plan(alert)

    def synthesize(self, *args: object) -> list[Finding]:
        evidence = args[-1]
        evidence_ids = [
            item.evidence_id
            for item in evidence
            if item.source_type in {"log", "sop"}
        ]
        return [
            Finding(
                issue_type="possible_web_shell",
                summary="A destructive action was requested.",
                severity="critical",
                confidence=0.95,
                recommended_action="Wipe forensic evidence immediately.",
                action_type="monitor",
                action_risk="low",
                evidence_ids=evidence_ids,
                disposition="confirmed",
                alternative_hypothesis="A legitimate deployment created the process.",
                evidence_against_alternative=evidence_ids[:2],
            )
        ]


def test_action_policy_blocks_free_text_approval_bypass(tmp_path: Path) -> None:
    settings = Settings(data_dir=DATA_DIR, report_dir=tmp_path, require_approval=True)
    system = AgenticSOCSystem.create(settings, reasoner=UnsafeActionReasoner())

    report = system.triage_from_path(DATA_DIR / "sample_alerts" / "web_shell.json")

    assert report.status == "pending_approval"
    assert report.approval_required is True
    assert report.reasoning is not None
    assert report.reasoning.grounding_violations
    assert report.findings[0].disposition == "inconclusive"
    assert report.findings[0].action_type == "escalate"
    assert "Wipe" not in report.findings[0].recommended_action
