from pathlib import Path

from agentic_soc.config import Settings
from agentic_soc.data_access import load_alert
from agentic_soc.workflow import AgenticSOCSystem

PROJECT_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_DIR / "data"


def test_workflow_generates_cited_report(tmp_path: Path) -> None:
    settings = Settings(data_dir=DATA_DIR, require_approval=False, report_dir=tmp_path)
    system = AgenticSOCSystem.create(settings)

    report = system.triage(load_alert(DATA_DIR / "sample_alerts" / "credential_stuffing.json"))

    assert report.status == "ready"
    assert report.metrics["tool_call_success_rate"] == 1.0
    assert any(finding.issue_type == "credential_stuffing" for finding in report.findings)
    assert "[SOP_CREDENTIAL_STUFFING]" in report.markdown
    assert (tmp_path / "alert-20260622-001.md").exists()


def test_workflow_requires_approval_for_web_shell(tmp_path: Path) -> None:
    settings = Settings(data_dir=DATA_DIR, require_approval=True, report_dir=tmp_path)
    system = AgenticSOCSystem.create(settings)

    report = system.triage(load_alert(DATA_DIR / "sample_alerts" / "web_shell.json"))

    assert report.status == "pending_approval"
    assert report.approval_required is True
    assert report.approval.status == "pending"
    assert "Approval Required" in report.markdown
