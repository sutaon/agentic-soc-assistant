from pathlib import Path

from fastapi.testclient import TestClient
from pydantic import SecretStr

from agentic_soc.api import create_app
from agentic_soc.config import Settings

PROJECT_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_DIR / "src" / "agentic_soc" / "data"


def _settings(tmp_path: Path) -> Settings:
    return Settings(data_dir=DATA_DIR, require_approval=False, report_dir=tmp_path)


def _alert_payload(alert_id: str = "api-alert-001") -> dict[str, str]:
    return {
        "alert_id": alert_id,
        "title": "Repeated failed login attempts",
        "description": "Multiple failed login events were observed for the same account.",
        "severity_hint": "medium",
    }


def test_health_endpoint(tmp_path: Path) -> None:
    with TestClient(create_app(_settings(tmp_path))) as client:
        response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.json()["service"] == "agentic-soc-assistant"
    assert response.json()["reasoning_backend"] == "rules"
    assert response.json()["threat_intel"]["source"] == "CISA KEV"
    assert response.json()["threat_intel"]["record_count"] == 4
    assert response.json()["threat_intel"]["stale"] is False


def test_triage_endpoint_abstains_without_entity_correlated_evidence(tmp_path: Path) -> None:
    with TestClient(create_app(_settings(tmp_path))) as client:
        response = client.post("/v1/triage", json=_alert_payload())

    assert response.status_code == 200
    body = response.json()
    assert body["alert_id"] == "api-alert-001"
    assert body["status"] == "review_required"
    assert body["approval_required"] is False
    assert body["reasoning"]["grounding_violations"] == []
    assert body["findings"]
    assert body["findings"][0]["issue_type"] == "needs_more_evidence"
    assert len(list(tmp_path.glob("api-alert-001-*.json"))) == 1


def test_triage_endpoint_enforces_configured_api_key(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    object.__setattr__(settings, "api_key", SecretStr("test-api-key"))

    with TestClient(create_app(settings)) as client:
        missing = client.post("/v1/triage", json=_alert_payload("missing-key"))
        invalid = client.post(
            "/v1/triage",
            json=_alert_payload("invalid-key"),
            headers={"X-API-Key": "wrong-api-key"},
        )
        authorized = client.post(
            "/v1/triage",
            json=_alert_payload("authorized-key"),
            headers={"X-API-Key": "test-api-key"},
        )

    assert missing.status_code == 401
    assert invalid.status_code == 401
    assert authorized.status_code == 200
    assert authorized.json()["alert_id"] == "authorized-key"


def test_triage_endpoint_rejects_invalid_alert(tmp_path: Path) -> None:
    invalid_payload = {
        "alert_id": "invalid-alert",
        "title": "Missing required description",
    }

    with TestClient(create_app(_settings(tmp_path))) as client:
        response = client.post("/v1/triage", json=invalid_payload)

    assert response.status_code == 422
    assert response.json()["detail"]
