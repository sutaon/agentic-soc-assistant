from pathlib import Path

import pytest

from agentic_soc.schemas import LogHit
from agentic_soc.security_tools import SecurityToolbox

DATA_DIR = Path(__file__).resolve().parents[1] / "src" / "agentic_soc" / "data"


def test_toolbox_queries_asset_and_logs() -> None:
    toolbox = SecurityToolbox.from_data_dir(DATA_DIR)

    assets = toolbox.query_assets("auth-gateway failed login alice")
    logs = toolbox.search_logs("failed login alice auth-gateway")
    vulns = toolbox.lookup_vulnerabilities("auth-gateway command injection")

    assert assets[0].hostname == "auth-gateway"
    assert any("failed login" in item.message for item in logs)
    assert vulns[0].cve_id == "CVE-2024-3400"


def test_toolbox_uses_exact_cve_matching_and_cached_kev() -> None:
    toolbox = SecurityToolbox.from_data_dir(DATA_DIR)

    kev = toolbox.lookup_threat_intel("investigate CVE-2024-3400 on the gateway")
    unrelated_local = toolbox.lookup_vulnerabilities(
        "investigate CVE-2021-44228",
        hostname="citizen-portal-99",
    )

    assert [item.cve_id for item in kev] == ["CVE-2024-3400"]
    assert unrelated_local == []


def test_toolbox_retry_records_success() -> None:
    toolbox = SecurityToolbox.from_data_dir(DATA_DIR)

    rows, observation = toolbox.call_with_retry(
        "query_assets",
        "auth-gateway",
        lambda: toolbox.query_assets("auth-gateway"),
        max_retries=2,
    )

    assert rows
    assert observation.ok is True
    assert observation.attempts == 1
    assert observation.query == ""
    assert len(observation.query_sha256) == 64
    assert observation.execution_id.startswith("tool-")


@pytest.mark.parametrize("limit", [0, 51])
def test_toolbox_rejects_unbounded_result_limits(limit: int) -> None:
    toolbox = SecurityToolbox.from_data_dir(DATA_DIR)

    with pytest.raises(ValueError, match="limit must be between"):
        toolbox.search_logs("auth-gateway", limit=limit)


def test_toolbox_rejects_invalid_retry_count() -> None:
    toolbox = SecurityToolbox.from_data_dir(DATA_DIR)

    with pytest.raises(ValueError, match="max_retries must be between"):
        toolbox.call_with_retry("search_logs", "query", lambda: [], max_retries=-1)


def test_log_search_applies_all_entity_and_time_filters() -> None:
    toolbox = SecurityToolbox.from_data_dir(DATA_DIR)
    toolbox.logs.extend(
        [
            LogHit(
                log_id="wrong-source",
                timestamp="2026-06-22T09:13:00+08:00",
                source="test",
                message="failed login on auth-gateway",
                fields={
                    "hostname": "auth-gateway",
                    "source_ip": "198.51.100.200",
                    "username": "alice",
                },
            ),
            LogHit(
                log_id="undated",
                source="test",
                message="failed login on auth-gateway",
                fields={
                    "hostname": "auth-gateway",
                    "source_ip": "45.83.12.9",
                    "username": "alice",
                },
            ),
        ]
    )

    results = toolbox.search_logs(
        "failed login alice auth-gateway",
        hostname="auth-gateway",
        source_ip="45.83.12.9",
        username="alice",
        observed_at=toolbox.logs[0].timestamp,
    )

    result_ids = {item.log_id for item in results}
    assert "log-auth-1001" in result_ids
    assert "wrong-source" not in result_ids
    assert "undated" not in result_ids
