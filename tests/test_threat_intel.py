import json
from pathlib import Path

import pytest

from agentic_soc.data_access import load_threat_intel
from agentic_soc.threat_intel import CISA_KEV_URL, fetch_cisa_kev, sync_cisa_kev


class FakeResponse:
    def __init__(self, payload: dict, url: str = CISA_KEV_URL) -> None:
        self.raw = json.dumps(payload).encode("utf-8")
        self.url = url

    def __enter__(self):
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def geturl(self) -> str:
        return self.url

    def read(self, size: int = -1) -> bytes:
        return self.raw[:size] if size >= 0 else self.raw


def _feed() -> dict:
    return {
        "catalogVersion": "test-1",
        "dateReleased": "2026-07-27T19:00:15Z",
        "vulnerabilities": [
            {
                "cveID": "CVE-2024-3400",
                "vendorProject": "Palo Alto Networks",
                "product": "PAN-OS",
                "vulnerabilityName": "PAN-OS command injection",
                "dateAdded": "2024-04-12",
                "shortDescription": "An unauthenticated attacker may execute commands.",
                "requiredAction": "Apply vendor mitigations and updates.",
                "dueDate": "2024-04-19",
                "knownRansomwareCampaignUse": "Known",
                "notes": "https://nvd.nist.gov/vuln/detail/CVE-2024-3400",
                "cwes": ["CWE-77"],
            }
        ],
    }


def test_fetch_cisa_kev_filters_and_preserves_provenance(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "agentic_soc.threat_intel.urlopen",
        lambda request, timeout: FakeResponse(_feed()),
    )

    snapshot = fetch_cisa_kev(["cve-2024-3400"])

    assert snapshot.catalog_version == "test-1"
    assert [record.cve_id for record in snapshot.records] == ["CVE-2024-3400"]
    assert snapshot.records[0].known_ransomware_campaign_use == "Known"
    assert len(snapshot.content_sha256) == 64
    assert snapshot.missing_cve_ids == []


def test_sync_cisa_kev_writes_a_valid_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "agentic_soc.threat_intel.urlopen",
        lambda request, timeout: FakeResponse(_feed()),
    )
    output = tmp_path / "cisa-kev.json"

    sync_cisa_kev(output, ["CVE-2024-3400"])

    loaded = load_threat_intel(output)
    assert loaded.records[0].product == "PAN-OS"


def test_fetch_cisa_kev_rejects_invalid_cve_before_network() -> None:
    with pytest.raises(ValueError, match="invalid CVE"):
        fetch_cisa_kev(["not-a-cve"])


def test_fetch_cisa_kev_rejects_redirect_outside_cisa(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "agentic_soc.threat_intel.urlopen",
        lambda request, timeout: FakeResponse(_feed(), "https://example.com/feed.json"),
    )

    with pytest.raises(RuntimeError, match="approved HTTPS origin"):
        fetch_cisa_kev(["CVE-2024-3400"])
