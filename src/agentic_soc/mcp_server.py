from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from .config import get_settings
from .security_tools import SecurityToolbox

settings = get_settings()
toolbox = SecurityToolbox.from_data_dir(settings.data_dir)
mcp = FastMCP("agentic-soc-assistant")


@mcp.tool()
def asset_query(query: str, limit: int = 5) -> list[dict[str, Any]]:
    """Query CMDB-like asset context."""

    return [item.model_dump() for item in toolbox.query_assets(query, limit=limit)]


@mcp.tool()
def vulnerability_intel(query: str, limit: int = 5) -> list[dict[str, Any]]:
    """Query vulnerability intelligence."""

    return [item.model_dump() for item in toolbox.lookup_vulnerabilities(query, limit=limit)]


@mcp.tool()
def log_search(query: str, limit: int = 5) -> list[dict[str, Any]]:
    """Search SIEM-like logs."""

    return [item.model_dump() for item in toolbox.search_logs(query, limit=limit)]


@mcp.tool()
def sop_search(query: str, limit: int = 5) -> list[dict[str, Any]]:
    """Search SOP knowledge base."""

    return [item.model_dump() for item in toolbox.search_sop(query, limit=limit)]


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
