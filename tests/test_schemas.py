import pytest
from pydantic import ValidationError

from agentic_soc.config import Settings
from agentic_soc.schemas import Alert, LogHit, VulnerabilityRecord


def _payload() -> dict[str, str]:
    return {
        "alert_id": "alert-001",
        "title": "A security alert",
        "description": "Evidence requires investigation.",
        "severity_hint": "medium",
        "source_ip": "192.0.2.10",
    }


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("alert_id", "../escape"),
        ("severity_hint", "urgent"),
        ("source_ip", "999.1.2.3"),
        ("description", ""),
    ],
)
def test_alert_rejects_invalid_boundary_input(field: str, value: str) -> None:
    payload = _payload()
    payload[field] = value

    with pytest.raises(ValidationError):
        Alert.model_validate(payload)


def test_vulnerability_severity_alias_is_normalized() -> None:
    record = VulnerabilityRecord(
        cve_id="CVE-TEST-1",
        title="Test",
        severity="moderate",
        cvss=5.0,
        summary="Test",
        mitigation="Test",
    )

    assert record.severity == "medium"


def test_log_risk_score_and_retry_settings_are_bounded() -> None:
    with pytest.raises(ValidationError):
        LogHit(log_id="bad", source="test", message="bad", risk_score=101)
    with pytest.raises(ValidationError):
        Settings(max_tool_retries=-1)


def test_blank_threat_intel_path_uses_packaged_snapshot() -> None:
    settings = Settings(threat_intel_path="")

    assert settings.threat_intel_path is None
