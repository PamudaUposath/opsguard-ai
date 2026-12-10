"""M0 checks 3-6 against REAL ThunderID tokens.

Prerequisites: ThunderID running, .env filled in, and in another terminal:
    uv run python -m mcp_server.poc_server
Run: uv run python poc/mcp_access_check.py
Tokens are never printed.
"""

import asyncio
import os
import sys

import httpx
from dotenv import load_dotenv
from fastmcp import Client

load_dotenv()
BASE = os.environ["THUNDERID_BASE_URL"].rstrip("/")
CA = os.environ["THUNDERID_CA_CERT"]
MCP_URL = os.environ["MCP_SERVER_URL"]
results: list[tuple[str, bool, str]] = []


def agent_token(resource: str | None) -> str:
    # With resource: token for the MCP server. Without resource AND scope, ThunderID
    # issues a token for the agent's default audience (wrong audience for the MCP server).
    data = {"grant_type": "client_credentials"}
    if resource:
        data |= {"resource": resource, "scope": "services-read services-restart"}
    r = httpx.post(f"{BASE}/oauth2/token", data=data, verify=CA, timeout=15,
                   auth=(os.environ["AGENT_CLIENT_ID"], os.environ["AGENT_CLIENT_SECRET"]))
    if r.status_code != 200:
        raise SystemExit(f"Token request failed: HTTP {r.status_code} {r.text[:300]}")
    return r.json()["access_token"]


def raw_status(token: str | None) -> tuple[int, str]:
    headers = {"Accept": "application/json, text/event-stream"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "m0-check", "version": "0"}}}
    r = httpx.post(MCP_URL, json=body, headers=headers, timeout=15)
    return r.status_code, r.headers.get("www-authenticate", "")


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}")


async def main() -> int:
    code, www = raw_status(None)
    check("5a missing token -> 401", code == 401 and "resource_metadata" in www, f"(HTTP {code})")
    code, _ = raw_status("not-a-jwt")
    check("5b malformed token -> 401", code == 401, f"(HTTP {code})")
    good = agent_token(MCP_URL)
    tampered = good[:-4] + ("AAAA" if not good.endswith("AAAA") else "BBBB")
    code, _ = raw_status(tampered)
    check("5c bad signature -> 401", code == 401, f"(HTTP {code})")
    code, _ = raw_status(agent_token(None))
    check("5d wrong audience (no resource) -> 401", code == 401, f"(HTTP {code})")

    code, _ = raw_status(good)
    check("3 valid ThunderID token accepted", code == 200, f"(HTTP {code})")
    async with Client(MCP_URL, auth=good) as c:
        names = sorted(t.name for t in await c.list_tools())
        check("4a read tool visible, restart hidden",
              "get_service_health" in names and "restart_service" not in names, f"tools={names}")
        res = await c.call_tool("get_service_health", {"service": "payments"})
        check("4b get_service_health allowed", res.data.get("service") == "payments", f"-> {res.data}")
        try:
            await c.call_tool("restart_service", {"service": "payments"})
            check("6 restart_service denied", False, "(call succeeded!)")
        except Exception as e:  # denial surfaces as an MCP error
            check("6 restart_service denied", True, f"({type(e).__name__}: {str(e)[:80]})")

    ok = all(r[1] for r in results)
    print(f"RESULT: {'PASS' if ok else 'FAIL'} ({sum(r[1] for r in results)}/{len(results)})")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
