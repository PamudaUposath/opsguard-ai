"""M0 check 2: the agent gets its own ThunderID token (OAuth client credentials).

Run: uv run python poc/agent_token_check.py
Requests BOTH services-read and services-restart. The investigator agent only holds
services-read through its role, so PASS = token issued with services-read and WITHOUT
services-restart (ThunderID issues the intersection of requested and granted scopes).
The token itself is never printed. Claims are decoded for display only; signature
verification happens in the MCP server.
"""

import base64
import json
import os
import sys

import httpx
from dotenv import load_dotenv

load_dotenv()


def jwt_claims(token: str) -> dict:
    payload = token.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))


def main() -> int:
    base = os.environ["THUNDERID_BASE_URL"].rstrip("/")
    ca = os.environ["THUNDERID_CA_CERT"]  # trust ThunderID's local cert; never verify=False
    audience = os.environ["MCP_SERVER_URL"]
    resp = httpx.post(
        f"{base}/oauth2/token",
        auth=(os.environ["AGENT_CLIENT_ID"], os.environ["AGENT_CLIENT_SECRET"]),
        data={
            "grant_type": "client_credentials",
            "resource": audience,
            "scope": "services-read services-restart",
        },
        verify=ca,
        timeout=15,
    )
    print(f"HTTP {resp.status_code}")
    if resp.status_code != 200:
        print(resp.text[:500])
        print("RESULT: FAIL")
        return 1

    claims = jwt_claims(resp.json()["access_token"])
    shown = {k: claims.get(k) for k in ("iss", "aud", "sub", "client_id", "scope", "grant_type", "exp")}
    print(json.dumps(shown, indent=2))
    scopes = set(str(claims.get("scope", "")).split())
    aud = claims.get("aud")
    aud_ok = audience in (aud if isinstance(aud, list) else [aud])
    ok = "services-read" in scopes and "services-restart" not in scopes and aud_ok
    print("RESULT: PASS" if ok else "RESULT: FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
