# Changelog

## Unreleased

### Documentation

- Linked the companion public Agentic SOC workbench and documented its structured response presentation.
- Clarified that the WordPress multi-model showcase and this repository's FastAPI/MCP/LangGraph runtime are independent implementations with shared safety boundaries.

## 0.3.0 - 2026-07-29

### Added

- Auditable `sync-intel` command for curated CISA KEV snapshots.
- Fifth read-only MCP capability for known-exploited-vulnerability lookup.
- Threat-intelligence provenance, freshness, ransomware-use, due-date, and feed-hash metadata.
- Four public-intelligence scenarios covering MOVEit, PAN-OS, KEV-only abstention, and benign login.
- Report-status and threat-intelligence-provenance evaluation metrics.

### Changed

- SOP documents no longer count as independent factual evidence.
- Credential-stuffing confirmation requires volume, event-type, and entity correlation.
- WebShell confirmation requires cross-source, cross-event telemetry.
- CVE lookup prioritizes exact IDs and asset/product relationships were corrected.
- Inconclusive findings now produce `review_required` instead of a misleading `ready` status.
- Bounded MCP to the validated 1.x API instead of accepting an unreviewed major-version upgrade.

### Security

- CISA synchronization is restricted to the official HTTPS origin with bounded timeout and response
  size.
- KEV-only matches cannot establish local exposure or compromise without local factual evidence.
