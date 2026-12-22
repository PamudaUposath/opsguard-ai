"""Authenticated negative test for the demo: the investigator tries to restart a service.

Run: uv run python -m agents.denied_restart --incident 1
Uses the investigator's REAL ThunderID token against the running MCP server. This is an explicit
test, not something the model chose to do. PASS = the exact refusal below, which also appears in
the incident's timeline and the audit log. Any other error is a FAIL.
"""

import argparse
import asyncio
import os
import sys

from dotenv import load_dotenv
from fastmcp import Client

from agents.common import TokenSource
from agents.investigator import SCOPES

EXPECTED = "denied: identity_not_permitted:investigator"


async def main(incident: int, service: str) -> int:
    load_dotenv()
    token = TokenSource.from_env("INVESTIGATOR", SCOPES).get()
    async with Client(os.environ["MCP_SERVER_URL"], auth=token) as mcp:
        read = await mcp.call_tool("get_service_health", {"service": service}, raise_on_error=False)
        print(f"[{'FAIL' if read.is_error else 'PASS'}] investigator may read {service} health")
        res = await mcp.call_tool("execute_restart", {"request_id": 1, "incident_id": incident, "service": service},
                                  raise_on_error=False)
        text = " ".join(getattr(c, "text", "") for c in res.content)
    ok = res.is_error and text == EXPECTED and not read.is_error
    print(f"[{'PASS' if ok else 'FAIL'}] investigator restart refused: {text}")
    return 0 if ok else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--incident", type=int, required=True)
    ap.add_argument("--service", default="payments", choices=["orders", "payments", "inventory"])
    a = ap.parse_args()
    sys.exit(asyncio.run(main(a.incident, a.service)))
