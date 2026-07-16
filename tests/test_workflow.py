import json
from pathlib import Path

import pytest

from agentic_soc.config import Settings
from agentic_soc.data_access import load_alert
from agentic_soc.workflow import AgenticSOCSystem

PROJECT_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_DIR / "src" / "agentic_soc" / "data"


def test_workflow_generates_cited_report(tmp_path: Path) -> None:
    settings = Settings(data_dir=DATA_DIR, require_approval=False, report_dir=tmp_path)
    system = AgenticSOCSystem.create(settings)

    report = system.triage(load_alert(DATA_DIR / "sample_alerts" / "credential_stuffing.json"))

    assert report.status == "ready"
    assert report.metrics["tool_call_success_rate"] == 1.0
    assert any(finding.issue_type == "credential_stuffing" for finding in report.findings)
    assert "[SOP_CREDENTIAL_STUFFING]" in report.markdown
    log_scores = [item.score for item in report.evidence if item.source_type == "log"]
    assert sorted(log_scores) == pytest.approx([0.76, 0.82])
    assert len(list(tmp_path.glob("alert-20260622-001-*.md"))) == 1


def test_workflow_requires_approval_for_web_shell(tmp_path: Path) -> None:
    settings = Settings(data_dir=DATA_DIR, require_approval=True, report_dir=tmp_path)
    system = AgenticSOCSystem.create(settings)

    report = system.triage(load_alert(DATA_DIR / "sample_alerts" / "web_shell.json"))

    assert report.status == "pending_approval"
    assert report.approval_required is True
    assert report.approval.status == "pending"
    assert "Approval Required" in report.markdown


def test_report_filenames_do_not_collide_for_similar_alert_ids(tmp_path: Path) -> None:
    settings = Settings(data_dir=DATA_DIR, require_approval=False, report_dir=tmp_path)
    system = AgenticSOCSystem.create(settings)
    base_alert = {
        "title": "Unusual connection",
        "description": "No matching threat indicator was found.",
        "severity_hint": "low",
    }

    system.triage({**base_alert, "alert_id": "A:B"})
    system.triage({**base_alert, "alert_id": "A-B"})

    reports = list(tmp_path.glob("*.json"))
    assert len(reports) == 2
    assert len({path.name for path in reports}) == 2
    assert {
        json.loads(path.read_text(encoding="utf-8"))["alert_id"] for path in reports
    } == {"A:B", "A-B"}


def test_workflow_does_not_confirm_cross_asset_web_shell_evidence(tmp_path: Path) -> None:
    settings = Settings(data_dir=DATA_DIR, require_approval=False, report_dir=tmp_path)
    system = AgenticSOCSystem.create(settings)

    report = system.triage(
        {
            "alert_id": "cross-asset-001",
            "title": "Possible web shell on auth-gateway",
            "description": "No matching process or web telemetry was found on this asset.",
            "severity_hint": "high",
            "hostname": "auth-gateway",
            "observed_at": "2026-06-22T10:35:00+08:00",
        }
    )

    web_findings = [item for item in report.findings if item.issue_type == "possible_web_shell"]
    assert web_findings
    assert web_findings[0].disposition == "inconclusive"
    assert report.status == "pending_approval"
    assert report.approval_required is True
    assert not any(item.evidence_id.startswith("LOG_LOG_WEB") for item in report.evidence)
