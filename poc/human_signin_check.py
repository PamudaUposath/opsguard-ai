"""M0 check 1: a human signs in to ThunderID (authorization code + PKCE S256).

Prerequisites: ThunderID running, MCP server running, HUMAN_CLIENT_ID in .env
(public "MCP Client" app, redirect URI http://localhost:8765/callback).
Run: uv run python -m poc.human_signin_check
A browser opens; sign in as `admin`. PASS = user token obtained for the MCP audience
and the admin (holding services-read + services-restart) sees and calls both tools.
Tokens are never printed.
"""

import asyncio
import base64
import hashlib
import json
import os
import secrets
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

import httpx
from dotenv import load_dotenv
from fastmcp import Client

load_dotenv()
BASE = os.environ["THUNDERID_BASE_URL"].rstrip("/")
CA = os.environ["THUNDERID_CA_CERT"]
MCP_URL = os.environ["MCP_SERVER_URL"]
CLIENT_ID = os.environ["HUMAN_CLIENT_ID"]
REDIRECT = "http://localhost:8765/callback"
SCOPE = "openid services-read services-restart"


def wait_for_code(expected_state: str) -> str:
    result: dict = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            q = parse_qs(urlparse(self.path).query)
            result.update({k: v[0] for k, v in q.items()})
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"OpsGuard M0: sign-in received. You can close this tab.")

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 8765), Handler) as srv:
        srv.timeout = 300
        srv.handle_request()
    if result.get("state") != expected_state:
        raise SystemExit("FAIL: state mismatch (possible CSRF) or no callback")
    if "error" in result:
        raise SystemExit(f"FAIL: {result.get('error')}: {result.get('error_description', '')}")
    return result["code"]


def claims(jwt: str) -> dict:
    p = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


async def main() -> int:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(24)
    url = f"{BASE}/oauth2/authorize?" + urlencode({
        "response_type": "code", "client_id": CLIENT_ID, "redirect_uri": REDIRECT,
        "scope": SCOPE, "state": state, "resource": MCP_URL,
        "code_challenge": challenge, "code_challenge_method": "S256",
    })
    print("Opening browser for ThunderID sign-in (sign in as admin)...")
    webbrowser.open(url)
    code = wait_for_code(state)

    r = httpx.post(f"{BASE}/oauth2/token", verify=CA, timeout=15, data={
        "grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT,
        "client_id": CLIENT_ID, "code_verifier": verifier, "resource": MCP_URL,
    })
    if r.status_code != 200:
        print(f"Token exchange failed: HTTP {r.status_code} {r.text[:300]}")
        print("RESULT: FAIL")
        return 1
    tok = r.json()
    c = claims(tok["access_token"])
    print(json.dumps({k: c.get(k) for k in ("iss", "aud", "sub", "client_id", "scope", "exp")}, indent=2))
    print(f"id_token returned: {'id_token' in tok}")

    async with Client(MCP_URL, auth=tok["access_token"]) as mcp:
        names = sorted(t.name for t in await mcp.list_tools())
        print(f"tools visible to signed-in admin: {names}")
        res = await mcp.call_tool("restart_service", {"service": "payments"}, raise_on_error=False)
        print(f"restart_service (simulated) -> error={res.is_error} {res.data}")
    ok = names == ["get_service_health", "restart_service"] and not res.is_error
    print("RESULT: PASS" if ok else "RESULT: FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
