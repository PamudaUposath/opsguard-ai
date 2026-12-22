"""Laptop check with REAL ThunderID tokens for both agents (needs ThunderID + .env; no Ollama).

The MCP server runs in-process with the real JWKS verifier and allowlist from .env; services
and the database are in-process and temporary. Tokens are never printed; claims are.
Run: uv run python -m integration.identity_check
"""

import asyncio
import base64
import json
import os
import socket
import sys
import tempfile
import threading
from pathlib import Path

import httpx
import httpx2
import uvicorn
from dotenv import load_dotenv
from fastmcp import Client
from fastmcp.server.auth.providers.jwt import JWTVerifier

from db.store import Store
from mcp_server.server import READ_TOOLS, SCOPES, AuditRejections, build_server
from security.identity import Allowlist
from services.app import SERVICES, create_app
from services.gateway import ServiceGateway
from services.monitor import scan

results: list[tuple[str, bool]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok))
    print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}")


def claims(token: str) -> dict:
    p = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))


def token(prefix: str, resource: str, scopes: list[str]) -> tuple[int, str | None]:
    base, ca = os.environ["THUNDERID_BASE_URL"].rstrip("/"), os.environ["THUNDERID_CA_CERT"]
    r = httpx.post(f"{base}/oauth2/token", verify=ca, timeout=15,
                   auth=(os.environ[f"{prefix}_CLIENT_ID"], os.environ[f"{prefix}_CLIENT_SECRET"]),
                   data={"grant_type": "client_credentials", "resource": resource, "scope": " ".join(scopes)})
    if r.status_code != 200:
        print(f"      {prefix}: HTTP {r.status_code} {r.text[:200]}")
        return r.status_code, None
    return 200, r.json()["access_token"]


def show(label: str, c: dict) -> None:
    print(f"      {label} claims: " + json.dumps({k: c[k] for k in sorted(c) if k not in ("jti",)}, default=str))


async def main() -> int:
    load_dotenv()
    missing = [k for k in ("INVESTIGATOR_CLIENT_ID", "INVESTIGATOR_CLIENT_SECRET", "RECOVERY_CLIENT_ID",
                           "RECOVERY_CLIENT_SECRET", "MCP_SERVER_URL", "THUNDERID_CA_CERT") if not os.getenv(k)]
    if missing:
        print(f"RESULT: NOT RUN (missing in .env: {', '.join(missing)})")
        return 2
    mcp_aud = os.environ["MCP_SERVER_URL"]
    allow = Allowlist.from_env()

    # ---- 1. tokens and claims ----
    code, inv = token("INVESTIGATOR", mcp_aud, SCOPES)  # ask for everything, incl. services-restart
    check("1 investigator token issued", code == 200, f"(HTTP {code})")
    code, rec = token("RECOVERY", mcp_aud, SCOPES)
    check("2 recovery token issued", code == 200, f"(HTTP {code})")
    if not (inv and rec):
        print("RESULT: FAIL (no tokens; check the console setup and .env)")
        return 1
    ci, cr = claims(inv), claims(rec)
    show("investigator", ci)
    show("recovery", cr)
    check("3 investigator scopes exclude services-restart",
          set(ci.get("scope", "").split()) == {"services-read", "logs-read", "incidents-read", "investigation-submit"},
          f"(scope={ci.get('scope')!r})")
    check("4 recovery scopes are services-restart only", set(cr.get("scope", "").split()) == {"services-restart"},
          f"(scope={cr.get('scope')!r})")
    aud_ok = all(mcp_aud in (c["aud"] if isinstance(c.get("aud"), list) else [c.get("aud")]) for c in (ci, cr))
    check("5 audience is the MCP resource server", aud_ok)
    check("6 claims needed by the identity policy are present",
          all(isinstance(c.get(k), (str, int, float)) and c.get(k) != "" for c in (ci, cr)
              for k in ("exp", "sub", "client_id")) and ci.get("grant_type") == cr.get("grant_type") == "client_credentials",
          f"(grant_type={ci.get('grant_type')!r}, sub==client_id: {ci.get('sub') == ci.get('client_id')})")
    check("7 allowlist matches the token client IDs",
          ci.get("client_id") == allow.investigator_client and cr.get("client_id") == allow.recovery_client)
    print(f"      identity-type claim present? {[k for k in ci if k in ('typ', 'entity_type', 'identity_type', 'act', 'roles', 'groups')] or 'none'}")

    # ---- 2. MCP server with the real verifier ----
    base, ca = os.environ["THUNDERID_BASE_URL"].rstrip("/"), os.environ["THUNDERID_CA_CERT"]
    verifier = JWTVerifier(jwks_uri=f"{base}/oauth2/jwks", issuer=base, audience=mcp_aud,
                           http_client=httpx2.AsyncClient(verify=ca, timeout=10))
    control = "identity-check-control-token-0123"
    store = Store(Path(tempfile.mkdtemp(prefix="opsguard-idc-")) / "idc.db")
    gw = ServiceGateway({n: httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app(n, control, 0.05)),
                                              base_url="http://svc") for n in SERVICES}, control)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    mcp = build_server(verifier, base, f"http://127.0.0.1:{port}", store, gw, allow)
    server = uvicorn.Server(uvicorn.Config(AuditRejections(mcp.http_app(), store), host="127.0.0.1", port=port,
                                           log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        await asyncio.sleep(0.05)
    url = f"http://127.0.0.1:{port}/mcp"
    try:
        hdr = {"Accept": "application/json, text/event-stream"}
        init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "idc", "version": "0"}}}
        tampered = inv[:-6] + ("AAAAAA" if not inv.endswith("AAAAAA") else "BBBBBB")
        _, api_tok = token("INVESTIGATOR", os.getenv("API_AUDIENCE", "http://localhost:8001/api"), ["services-read"])
        for label, t in [("missing", None), ("malformed", "not-a-jwt"), ("tampered signature", tampered),
                         ("wrong audience (API)", api_tok)]:
            if label.startswith("wrong") and t is None:
                print("      (no API-audience token issued for the investigator: also a refusal)")
                continue
            r = httpx.post(url, json=init, headers={**hdr, **({"Authorization": f"Bearer {t}"} if t else {})}, timeout=10)
            check(f"8 {label} token -> 401", r.status_code == 401, f"(HTTP {r.status_code})")

        async with Client(url, auth=inv) as c:
            names = {t.name for t in await c.list_tools()}
            check("9 investigator sees read + findings tools only",
                  names == {*READ_TOOLS, "claim_investigation", "submit_findings"}, f"{sorted(names)}")
            res = await c.call_tool("get_service_health", {"service": "payments"}, raise_on_error=False)
            check("10 investigator read allowed", not res.is_error and res.data["service"] == "payments")
            res = await c.call_tool("execute_restart", {"request_id": 1, "incident_id": 1, "service": "payments"},
                                    raise_on_error=False)
            text = " ".join(getattr(x, "text", "") for x in res.content)
            check("11 investigator restart denied (authenticated negative test)",
                  res.is_error and text == "denied: identity_not_permitted:investigator", f"({text})")

        await gw.inject("payments", "http500")
        await gw.traffic("payments", 8)
        iid = (await scan(store, gw))["opened"][0]
        async with Client(url, auth=inv) as c:
            job = (await c.call_tool("claim_investigation", {})).data
            sub = (await c.call_tool("submit_findings", {
                "investigation_id": job["investigation_id"], "incident_id": iid, "root_cause": "identity check",
                "evidence": ["health unhealthy"], "uncertainty": "scripted", "proposed_action": "restart",
                "service": "payments", "rationale": "identity check"})).data
        rid = sub["recovery_request_id"]
        async with Client(url, auth=rec) as c:
            names = {t.name for t in await c.list_tools()}
            check("12 recovery sees restart tools only", names == {"list_approved_recoveries", "execute_restart"})
            args = {"request_id": rid, "incident_id": iid, "service": "payments"}
            res = await c.call_tool("execute_restart", args, raise_on_error=False)
            check("13 restart before approval denied", res.is_error and "approval_not_granted" in res.content[0].text)
            store.decide(rid, "integration-check-human", True, iid, "payments", "restart")
            res = await c.call_tool("execute_restart", args, raise_on_error=False)
            check("14 approved restart executed and verified", not res.is_error and res.data["succeeded"] is True)
            res = await c.call_tool("execute_restart", args, raise_on_error=False)
            check("15 replay denied", res.is_error and "approval_already_used" in res.content[0].text)
        check("16 exactly one restart happened", (await gw.health("payments"))["restarts"] == 1)
        actors = {(e["actor"], e["actor_type"]) for e in store.list_audit(200) if e["actor_type"] != "system"}
        print(f"      audit actors: {sorted(actors)}")
    finally:
        server.should_exit = True
    ok = all(r[1] for r in results)
    print(f"RESULT: {'PASS' if ok else 'FAIL'} ({sum(r[1] for r in results)}/{len(results)}) (REAL ThunderID tokens)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
