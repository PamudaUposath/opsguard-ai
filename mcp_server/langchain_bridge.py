"""Expose MCP tools to LangChain through an authenticated FastMCP client.

Replaces langchain-mcp-adapters (incompatible with fastmcp 4.x / mcp 2.x).
Only tools the server lists for this token are wrapped, so the model never sees
tools the identity is not permitted to use. The server still enforces every call.
"""

import json

from fastmcp import Client
from langchain_core.tools import StructuredTool

MAX_RESULT_CHARS = 4000  # bound tool output passed back to the model (untrusted data)


async def load_mcp_tools(client: Client) -> list[StructuredTool]:
    tools = []
    for t in await client.list_tools():
        async def _call(_name: str = t.name, **kwargs) -> str:
            res = await client.call_tool(_name, kwargs, raise_on_error=False)
            if res.is_error:
                text = " ".join(getattr(c, "text", "") for c in res.content)
                return f"ERROR: {text}"[:MAX_RESULT_CHARS]
            payload = res.structured_content if res.structured_content is not None else res.data
            return json.dumps(payload, default=str)[:MAX_RESULT_CHARS]

        tools.append(StructuredTool.from_function(
            coroutine=_call, name=t.name, description=t.description or t.name,
            args_schema=t.input_schema,
        ))
    return tools
