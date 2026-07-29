from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from .config import get_settings
from .security_tools import SecurityToolbox

settings = get_settings()
toolbox = SecurityToolbox.from_data_dir(
    settings.data_dir,
    retrieval_min_score=settings.retrieval_min_score,
    retrieval_relative_threshold=settings.retrieval_relative_threshold,
    threat_intel_path=settings.threat_intel_path,
)
mcp = FastMCP("agentic-soc-assistant")


@mcp.tool()
def asset_query(
    query: str,
    limit: int = 5,
    hostname: str | None = None,
    ip: str | None = None,
) -> list[dict[str, Any]]:
    """Query CMDB-like asset context."""

    return [
        item.model_dump()
        for item in toolbox.query_assets(query, limit=limit, hostname=hostname, ip=ip)
    ]


@mcp.tool()
def vulnerability_intel(
    query: str,
    limit: int = 5,
    hostname: str | None = None,
) -> list[dict[str, Any]]:
    """Query vulnerability intelligence."""

    return [
        item.model_dump()
        for item in toolbox.lookup_vulnerabilities(query, limit=limit, hostname=hostname)
    ]


@mcp.tool()
def known_exploited_vulnerability(
    query: str,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Query the locally cached CISA KEV snapshot with source provenance."""

    return [item.model_dump() for item in toolbox.lookup_threat_intel(query, limit=limit)]


@mcp.tool()
def log_search(
    query: str,
    limit: int = 5,
    hostname: str | None = None,
    source_ip: str | None = None,
    username: str | None = None,
) -> list[dict[str, Any]]:
    """Search SIEM-like logs."""

    return [
        item.model_dump()
        for item in toolbox.search_logs(
            query,
            limit=limit,
            hostname=hostname,
            source_ip=source_ip,
            username=username,
        )
    ]


@mcp.tool()
def sop_search(query: str, limit: int = 5) -> list[dict[str, Any]]:
    """Search SOP knowledge base."""

    return [item.model_dump() for item in toolbox.search_sop(query, limit=limit)]


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
