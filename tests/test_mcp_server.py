import asyncio
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def _exercise_mcp_server() -> tuple[list[str], bool, str]:
    parameters = StdioServerParameters(
        command=sys.executable,
        args=["-m", "agentic_soc.mcp_server"],
    )
    async with stdio_client(parameters) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            listing = await session.list_tools()
            result = await session.call_tool(
                "known_exploited_vulnerability",
                arguments={"query": "CVE-2024-3400", "limit": 1},
            )
    names = sorted(tool.name for tool in listing.tools)
    text = result.content[0].text if result.content else ""
    return names, bool(result.isError), text


def test_mcp_stdio_handshake_lists_and_calls_read_only_tools() -> None:
    names, is_error, content = asyncio.run(_exercise_mcp_server())

    assert names == [
        "asset_query",
        "known_exploited_vulnerability",
        "log_search",
        "sop_search",
        "vulnerability_intel",
    ]
    assert is_error is False
    assert "CVE-2024-3400" in content
    assert "PAN-OS" in content
