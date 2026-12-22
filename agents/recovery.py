"""Recovery agent: deterministic executor with its own restricted ThunderID identity.

Run: uv run python -m agents.recovery          (normally started by scripts/start)
     uv run python -m agents.recovery --once   (process approved requests once, then exit)

It holds only services-restart on the MCP resource server. It reads the list of approved,
unexpired requests and calls execute_restart for each with the exact incident and service the
human approved. The MCP server consumes the approval atomically, restarts the simulated
service, verifies health and records the outcome; a replay or changed target is refused there.
No LLM is involved, so log content cannot influence it.
"""

import argparse
import asyncio
import json
import os

from dotenv import load_dotenv
from fastmcp import Client

from agents.common import TokenSource

SCOPES = ["services-restart"]


async def run_once(mcp: Client) -> list[dict]:
    results = []
    for req in (await mcp.call_tool("list_approved_recoveries", {})).data["approved"]:
        res = await mcp.call_tool("execute_restart", {"request_id": req["id"], "incident_id": req["incident_id"],
                                                      "service": req["service"]}, raise_on_error=False)
        if res.is_error:
            results.append({"request_id": req["id"], "refused": " ".join(getattr(c, "text", "") for c in res.content)})
        else:
            results.append(res.data)
    return results


async def main(once: bool) -> int:
    load_dotenv()
    tokens = TokenSource.from_env("RECOVERY", SCOPES)
    print("recovery: waiting for approved recovery requests")
    while True:
        try:
            async with Client(os.environ["MCP_SERVER_URL"], auth=tokens.get()) as mcp:
                for r in await run_once(mcp):
                    print(f"recovery: {json.dumps(r, default=str)}")
            if once:
                return 0
        except Exception as e:
            print(f"recovery: cycle failed: {type(e).__name__}: {str(e)[:160]}")
            if once:
                return 1
        await asyncio.sleep(2)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    try:
        raise SystemExit(asyncio.run(main(ap.parse_args().once)))
    except KeyboardInterrupt:
        pass
