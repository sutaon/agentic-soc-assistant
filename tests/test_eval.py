import json
from pathlib import Path

import pytest

from agentic_soc.config import Settings
from agentic_soc.eval.offline import OfflineEvaluator
from agentic_soc.reasoning import RuleBasedReasoner
from agentic_soc.schemas import Alert, Finding
from agentic_soc.workflow import AgenticSOCSystem

PROJECT_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_DIR / "src" / "agentic_soc" / "data"


def test_offline_eval_enforces_tool_action_and_finding_expectations(tmp_path: Path) -> None:
    dataset = tmp_path / "regression.jsonl"
    case = {
        "case_id": "intentional-regression",
        "alert": {
            "alert_id": "eval-regression-001",
            "title": "Failed login burst",
            "description": "Repeated failed login and MFA failures against auth-gateway.",
            "severity_hint": "high",
            "hostname": "auth-gateway",
        },
        "expected_evidence_ids": ["SOP_CREDENTIAL_STUFFING"],
        "expected_action_keywords": ["impossible-action"],
        "expected_tool_names": ["lookup_vulnerabilities"],
        "expected_finding_types": ["possible_web_shell"],
        "expected_dispositions": {"possible_web_shell": "confirmed"},
        "minimum_confidence": {"possible_web_shell": 0.8},
    }
    dataset.write_text(json.dumps(case) + "\n", encoding="utf-8")
    settings = Settings(data_dir=DATA_DIR, report_dir=tmp_path, require_approval=False)
    evaluator = OfflineEvaluator(AgenticSOCSystem.create(settings), dataset)

    result = evaluator.evaluate()

    assert result["passed"] is False
    assert result["metrics"]["expected_tool_coverage"] == 0.0
    assert result["metrics"]["tool_selection_precision"] == 0.0
    assert result["metrics"]["action_keyword_recall"] == 0.0
    assert result["metrics"]["finding_recall"] == 0.0
    assert result["metrics"]["finding_precision"] == 0.0


class InconclusiveReasoner:
    backend_name = "inconclusive-test"
    model_name = "test-model"

    def plan(self, alert: Alert):
        return RuleBasedReasoner().plan(alert)

    def synthesize(self, *args: object) -> list[Finding]:
        return [
            Finding(
                issue_type="credential_stuffing",
                summary="The model declined to substantiate the alert.",
                severity="high",
                confidence=0.1,
                recommended_action="Escalate.",
                action_type="escalate",
                action_risk="low",
                disposition="inconclusive",
            )
        ]


def test_offline_eval_cannot_pass_by_returning_inconclusive(tmp_path: Path) -> None:
    dataset = tmp_path / "confirmed-required.jsonl"
    case = {
        "case_id": "confirmation-required",
        "alert": {
            "alert_id": "eval-confirmed-001",
            "title": "Failed login burst against auth-gateway",
            "description": "Repeated failed login and MFA failures against auth-gateway.",
            "severity_hint": "high",
            "hostname": "auth-gateway",
        },
        "expected_evidence_ids": ["SOP_CREDENTIAL_STUFFING"],
        "expected_action_keywords": ["human"],
        "expected_tool_names": ["query_assets", "search_logs", "search_sop"],
        "expected_finding_types": ["credential_stuffing"],
        "expected_dispositions": {"credential_stuffing": "confirmed"},
        "minimum_confidence": {"credential_stuffing": 0.8},
    }
    dataset.write_text(json.dumps(case) + "\n", encoding="utf-8")
    settings = Settings(data_dir=DATA_DIR, report_dir=tmp_path, require_approval=False)
    system = AgenticSOCSystem.create(settings, reasoner=InconclusiveReasoner())

    result = OfflineEvaluator(system, dataset).evaluate()

    assert result["passed"] is False
    assert result["metrics"]["finding_recall"] == 0.0
    assert result["metrics"]["citation_validity"] == 0.0
    assert result["metrics"]["faithfulness_proxy"] == 0.0


def test_offline_eval_rejects_incomplete_finding_expectations(tmp_path: Path) -> None:
    dataset = tmp_path / "malformed.jsonl"
    dataset.write_text(
        json.dumps(
            {
                "case_id": "malformed",
                "alert": {
                    "alert_id": "malformed-001",
                    "title": "Failed login",
                    "description": "Repeated failures.",
                },
                "expected_finding_types": ["credential_stuffing"],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    settings = Settings(data_dir=DATA_DIR, report_dir=tmp_path, require_approval=False)
    evaluator = OfflineEvaluator(AgenticSOCSystem.create(settings), dataset)

    with pytest.raises(ValueError, match="expected_dispositions must cover"):
        evaluator.evaluate()
