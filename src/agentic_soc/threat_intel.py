from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from .data_access import dump_json
from .schemas import ThreatIntelRecord, ThreatIntelSnapshot

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
ALLOWED_CISA_HOST = "www.cisa.gov"
MAX_FEED_BYTES = 20_000_000
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
USER_AGENT = "agentic-soc-assistant/0.3 (+defensive-security-research)"


def _normalize_cve_ids(cve_ids: Iterable[str] | None) -> list[str]:
    if cve_ids is None:
        return []
    normalized = sorted({value.strip().upper() for value in cve_ids if value.strip()})
    invalid = [value for value in normalized if not CVE_PATTERN.fullmatch(value)]
    if invalid:
        raise ValueError(f"invalid CVE ID(s): {', '.join(invalid)}")
    return normalized


def fetch_cisa_kev(
    cve_ids: Iterable[str] | None = None,
    *,
    timeout_seconds: float = 20.0,
) -> ThreatIntelSnapshot:
    if not 0 < timeout_seconds <= 120:
        raise ValueError("timeout_seconds must be between 0 and 120")

    requested_cves = _normalize_cve_ids(cve_ids)
    request = Request(
        CISA_KEV_URL,
        headers={"Accept": "application/json", "User-Agent": USER_AGENT},
        method="GET",
    )
    try:
        with urlopen(request, timeout=timeout_seconds) as response:  # noqa: S310
            final_url = response.geturl()
            parsed_url = urlparse(final_url)
            if parsed_url.scheme != "https" or parsed_url.hostname != ALLOWED_CISA_HOST:
                raise RuntimeError("CISA KEV request redirected outside the approved HTTPS origin")
            raw_payload = response.read(MAX_FEED_BYTES + 1)
    except (HTTPError, URLError, TimeoutError) as exc:
        raise RuntimeError(f"CISA KEV request failed: {exc}") from exc

    if len(raw_payload) > MAX_FEED_BYTES:
        raise RuntimeError(f"CISA KEV response exceeded {MAX_FEED_BYTES} bytes")
    try:
        payload = json.loads(raw_payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("CISA KEV returned invalid UTF-8 JSON") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise RuntimeError("CISA KEV response does not match the expected catalog schema")

    requested_set = set(requested_cves)
    records: list[ThreatIntelRecord] = []
    for item in payload["vulnerabilities"]:
        cve_id = str(item.get("cveID", "")).upper()
        if requested_set and cve_id not in requested_set:
            continue
        records.append(
            ThreatIntelRecord(
                cve_id=cve_id,
                vendor_project=item.get("vendorProject", ""),
                product=item.get("product", ""),
                vulnerability_name=item.get("vulnerabilityName", ""),
                short_description=item.get("shortDescription", ""),
                required_action=item.get("requiredAction", ""),
                date_added=item.get("dateAdded"),
                due_date=item.get("dueDate"),
                known_ransomware_campaign_use=item.get(
                    "knownRansomwareCampaignUse", "Unknown"
                ),
                notes=item.get("notes", ""),
                cwes=item.get("cwes", []),
            )
        )

    found_cves = {record.cve_id for record in records}
    return ThreatIntelSnapshot(
        source_url=CISA_KEV_URL,
        catalog_version=str(payload.get("catalogVersion", "unknown")),
        catalog_released_at=payload["dateReleased"],
        fetched_at=datetime.now(UTC),
        content_sha256=hashlib.sha256(raw_payload).hexdigest(),
        records=sorted(records, key=lambda record: record.cve_id),
        missing_cve_ids=sorted(requested_set.difference(found_cves)),
    )


def sync_cisa_kev(
    output_path: Path,
    cve_ids: Iterable[str] | None = None,
    *,
    timeout_seconds: float = 20.0,
) -> ThreatIntelSnapshot:
    snapshot = fetch_cisa_kev(cve_ids, timeout_seconds=timeout_seconds)
    dump_json(output_path, snapshot)
    return snapshot
