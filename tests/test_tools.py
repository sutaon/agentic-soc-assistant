from pathlib import Path

from agentic_soc.security_tools import SecurityToolbox

DATA_DIR = Path(__file__).resolve().parents[1] / "data"


def test_toolbox_queries_asset_and_logs() -> None:
    toolbox = SecurityToolbox.from_data_dir(DATA_DIR)

    assets = toolbox.query_assets("auth-gateway failed login alice")
    logs = toolbox.search_logs("failed login alice auth-gateway")
    vulns = toolbox.lookup_vulnerabilities("auth-gateway command injection")

    assert assets[0].hostname == "auth-gateway"
    assert any("failed login" in item.message for item in logs)
    assert vulns[0].cve_id == "CVE-2024-3400"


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
