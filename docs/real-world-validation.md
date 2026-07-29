# Real-world public-data validation

Validation date: 2026-07-29 (Asia/Shanghai)

## Scope

This validation uses real, publicly available defensive threat intelligence. It does not scan,
probe, or exploit any internet host. CISA/NVD fields are real network data; asset inventory,
alerts, and telemetry are synthetic and use documentation address ranges so the run is safe and
reproducible.

## Sources

- CISA Known Exploited Vulnerabilities JSON:
  `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
- CISA advisory AA23-158A for MOVEit/LEMURLOOT defensive indicators:
  `https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-158a`
- NVD CVE 2.0 API and detail pages for `CVE-2021-44228`, `CVE-2022-22965`,
  `CVE-2023-34362`, and `CVE-2024-3400`
- MITRE ATT&CK `T1110.004` Credential Stuffing:
  `https://attack.mitre.org/techniques/T1110/004/`

The captured CISA catalog version is `2026.07.27`, released at
`2026-07-27T19:00:15.8632Z` and fetched at `2026-07-29T08:49:14.164130Z`. The SHA-256 of the
complete downloaded feed is
`e0326281b91c4f9a5be6bc01b0d0edbbfa933643bc96e5382cd1081b16d8170a`.

## Findings from the v0.2.0 baseline

| Shortcoming | Practical risk | v0.3.0 change |
| --- | --- | --- |
| Vulnerability data was static and lacked source/freshness fields | Analysts could not distinguish high CVSS from confirmed in-the-wild exploitation | Added CISA KEV sync, catalog version, timestamps, source URL, due date, ransomware flag, and feed hash |
| SOP counted as an independent source for attack confirmation | One weak event plus a procedure document could be treated as confirmed malicious activity | SOP is now guidance only; confirmed findings require factual evidence |
| Any matching failed-login log could trigger credential-stuffing confirmation | Normal user mistakes could be overclassified | Added failure-volume threshold, two authentication event types, and entity correlation |
| WebShell classification relied heavily on alert text | Scanner signatures could be mistaken for successful execution | Confirmation now requires two event types across independent telemetry sources |
| CVE matching was fuzzy | A query could return an unrelated vulnerability | CVE IDs now use exact matching before ranking |
| Asset product descriptions did not consistently match affected products | Technically impossible exposure relationships could appear valid | Aligned PAN-OS, MOVEit, and Spring/Tomcat asset context with vulnerability conditions |
| Evaluation covered only three internally aligned cases | Perfect metrics did not test abstention or public-intelligence provenance | Added a separate four-case public-intelligence scenario gate |
| MCP had no major-version ceiling | A fresh install could silently cross an unvalidated protocol/runtime boundary | Constrained MCP to the version 1 API used by this project and verified a real stdio handshake |

## Scenario results

| Case | Evidence path | Expected and observed result |
| --- | --- | --- |
| MOVEit LEMURLOOT indicators | Reverse proxy `human2.aspx` / `X-siLock-Comment` + EDR file event + asset exposure + CISA KEV | `possible_web_shell=confirmed`, `vulnerability_exposure=confirmed`, high-risk action pending approval |
| PAN-OS CVE-2024-3400 exposure | Authenticated vulnerability record + PAN-OS asset + CISA KEV; no exploit telemetry | `vulnerability_exposure=confirmed`; no WebShell or local-compromise claim |
| Log4Shell report for unknown asset | CISA KEV hit, but no CMDB asset, local exposure record, or telemetry | `needs_more_evidence=inconclusive`, report requires review |
| Single failed login | One entity-correlated failed-login event with count 1 and no MFA/burst corroboration | `needs_more_evidence=inconclusive`, no credential-stuffing confirmation |

The reference run evaluated four cases. Retrieval recall, tool-call success, faithfulness proxy,
expected-tool coverage, tool-selection precision, action-keyword recall, citation validity,
finding recall, finding precision, report-status accuracy, and threat-intelligence provenance
validity were all `1.0`; grounding violations were `0`.

These values describe only the checked-in four-case benchmark. They are not production accuracy,
recall, or false-positive-rate claims.

## Reproduction

```powershell
agentic-soc sync-intel --output threat-intel/cisa-kev.json `
  --cve CVE-2021-44228 --cve CVE-2022-22965 `
  --cve CVE-2023-34362 --cve CVE-2024-3400
$env:AGENTIC_SOC_THREAT_INTEL_PATH = "threat-intel/cisa-kev.json"
agentic-soc eval `
  --dataset src/agentic_soc/data/eval/real_world_cases.jsonl `
  --fail-on-regression
```

## Verification environment

Local verification completed on Python 3.12 with Ruff, 45 tests, both evaluation datasets, an
MCP stdio initialize/list/call round trip, FastAPI health and triage requests, and installation of
the built wheel into a clean Python 3.11 environment. Docker was not installed on the validation
host, so the v0.3.0 image itself was not rebuilt locally; the repository keeps the non-root Compose
health check as a required GitHub Actions job.

## Remaining limitations

- The project still has no production CMDB, SIEM, EDR, WAF, ticketing, or SOAR connector.
- Public indicators are converted into synthetic telemetry; no customer incident data was used.
- Four cases are too small to estimate production precision, recall, latency, or analyst-time savings.
- The local "semantic" retriever uses deterministic hash embeddings; pgvector and Elasticsearch
  remain adapter hooks rather than validated production retrieval paths.
- CISA synchronization is pull-based and cached. Operators still need scheduling, proxy support,
  retention policy, monitoring, and an approved update process.
- The approval node records a pending decision but does not yet provide durable LangGraph
  interrupt/checkpoint/resume behavior or execute remediation.
- Rule coverage remains narrow. SQL injection, SSRF, XSS, malware, cloud identity, and lateral
  movement need additional evidence policies and representative datasets.
- TLS and a recorded SHA-256 protect transport and reproducibility, but the upstream CISA feed is
  not independently signed by this project.
