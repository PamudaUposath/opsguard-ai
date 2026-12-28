"""Create OpsGuard's identities in ThunderID: docs/setup.md step 3 without the console clicking.

Run: uv run python -m scripts.setup_identities
Asks for the ThunderID admin password and for new passwords for ops-admin and ops-dev (hidden
input, never stored or printed). Uses ThunderID's documented management API with TLS verified.
Safe to run again: what exists is checked and kept, never changed or deleted. Agent secrets are
returned by ThunderID only once, so each goes straight into .env and is never printed.
"""

import base64
import getpass
import hashlib
import os
import secrets
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
from dotenv import dotenv_values, load_dotenv, set_key

from backend.auth import API_SCOPES, ROLE_MATRIX
from mcp_server.server import SCOPES as MCP_SCOPES

ROOT = Path(__file__).resolve().parent.parent
CALLBACK = "http://localhost:8001/api/auth/callback"
DASHBOARD = "OpsGuard Dashboard"
AGENTS = {"opsguard-investigator": "INVESTIGATOR", "opsguard-recovery": "RECOVERY"}
USERS = ("ops-admin", "ops-dev")
SYSTEM_RESOURCE = "https://localhost:8090/mcp"  # fixed in ThunderID 1.1.1's own bootstrap file, whatever its URL


class SetupError(Exception):
    """A problem the operator can act on. Messages never contain a secret."""


def sign_in(http: httpx.Client, base: str, username: str, password: str) -> str:
    """Admin access token through the console's own client: authorization code + PKCE."""
    verifier, state = secrets.token_urlsafe(64), secrets.token_urlsafe(24)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    redirect = f"{base}/console"
    r = http.get("/oauth2/authorize", params={
        "response_type": "code", "client_id": "CONSOLE", "redirect_uri": redirect, "scope": "openid system",
        "state": state, "resource": SYSTEM_RESOURCE, "code_challenge": challenge, "code_challenge_method": "S256"})
    q = parse_qs(urlparse(r.headers.get("location", "")).query)
    if "authId" not in q or "executionId" not in q:
        why = (q.get("errorMessage") or q.get("error_description") or [f"HTTP {r.status_code}"])[0]
        raise SetupError(f"ThunderID refused the console sign-in: {why}")
    execution = q["executionId"][0]
    step = call(http, "POST", "/flow/execute", {"executionId": execution})
    step = call(http, "POST", "/flow/execute", {
        "executionId": execution, "challengeToken": step.get("challengeToken", ""), "action": "action_001",
        "inputs": {"username": username, "password": password}})
    if step.get("flowStatus") != "COMPLETE" or not step.get("assertion"):
        raise SetupError("ThunderID did not accept the admin username or password")
    done = call(http, "POST", "/oauth2/auth/callback", {"authId": q["authId"][0], "assertion": step["assertion"]})
    back = parse_qs(urlparse(done["redirect_uri"]).query)
    if back.get("state") != [state] or "code" not in back:
        raise SetupError("sign-in did not return a valid code")
    r = http.post("/oauth2/token", data={
        "grant_type": "authorization_code", "code": back["code"][0], "redirect_uri": redirect,
        "client_id": "CONSOLE", "code_verifier": verifier, "resource": SYSTEM_RESOURCE})
    if r.status_code != 200:
        raise SetupError(f"admin token request failed: HTTP {r.status_code}")
    if "system" not in r.json().get("scope", "").split():
        raise SetupError("this account is not a ThunderID administrator (no 'system' permission)")
    return r.json()["access_token"]


def call(http: httpx.Client, method: str, path: str, body: dict | None = None) -> dict:
    r = http.request(method, path, json=body)
    if r.status_code >= 300:
        try:  # ThunderID's error code and text only; the request body may hold a password
            err = r.json()
            text = err.get("description") or err.get("message") or ""
            detail = f"{err.get('code', '')} {text.get('defaultValue', '') if isinstance(text, dict) else text}"
        except (ValueError, AttributeError):
            detail = ""
        raise SetupError(f"{method} {path}: HTTP {r.status_code} {detail}".strip())
    return r.json() if r.content else {}


def listing(http: httpx.Client, path: str, key: str) -> list[dict]:
    items: list[dict] = []
    while True:
        page = call(http, "GET", f"{path}?limit=100&offset={len(items)}")
        got = page.get(key) or []
        items += got
        if not got or len(items) >= page.get("totalResults", 0):
            return items


def find(items: list[dict], **want) -> dict | None:
    return next((i for i in items if all(i.get(k) == v for k, v in want.items())), None)


def oauth(entity: dict) -> dict:
    return next((c["config"] for c in entity.get("inboundAuthConfig") or [] if c.get("type") == "oauth2"), {})


def provision(http: httpx.Client, env_file: Path, mcp_aud: str, api_aud: str, new_password, say=print) -> None:
    """`http` must carry the admin token. `new_password(username)` is called only for users to create."""
    ous = listing(http, "/organization-units", "organizationUnits")
    ou = (find(ous, handle="default") or {}).get("id")
    if not ou:
        raise SetupError("the default organization unit is missing: ThunderID's first-time setup did not finish")

    def report(kind: str, name: str, created: bool) -> None:
        say(f"{'created' if created else 'kept   '}  {kind}: {name}")

    # ---- resource servers and permission handles ----
    servers = {}
    known = listing(http, "/resource-servers", "resourceServers")
    for name, identifier, handles in (("OpsGuard MCP", mcp_aud, MCP_SCOPES), ("OpsGuard API", api_aud, API_SCOPES)):
        rs = find(known, identifier=identifier)
        report("resource server", name, rs is None)
        rs = rs or call(http, "POST", "/resource-servers", {"name": name, "identifier": identifier, "ouId": ou})
        servers[name] = rs["id"]
        path = f"/resource-servers/{rs['id']}/actions"
        have = {a["handle"] for a in listing(http, path, "actions")}
        for h in handles:
            if h not in have:
                made = call(http, "POST", path, {"name": h, "handle": h})
                if made.get("permission", h) != h:
                    raise SetupError(f"ThunderID named the permission {made['permission']!r}, expected {h!r}")

    # ---- agents ----
    env = dotenv_values(env_file)
    known = listing(http, "/agents", "agents")
    subjects: dict[str, tuple[str, str]] = {}
    for name, prefix in AGENTS.items():
        agent = find(known, name=name)
        report("agent", name, agent is None)
        if agent is None:
            agent = call(http, "POST", "/agents", {
                "ouId": ou, "type": "default", "name": name, "inboundAuthConfig": [{"type": "oauth2", "config": {
                    "grantTypes": ["client_credentials"], "tokenEndpointAuthMethod": "client_secret_basic"}}]})
            cfg = oauth(agent)
            if not cfg.get("clientId") or not cfg.get("clientSecret"):
                raise SetupError(f"ThunderID returned no credentials for {name}")
            set_key(env_file, f"{prefix}_CLIENT_ID", cfg["clientId"])
            set_key(env_file, f"{prefix}_CLIENT_SECRET", cfg["clientSecret"])
        else:
            client_id = oauth(call(http, "GET", f"/agents/{agent['id']}")).get("clientId")
            if env.get(f"{prefix}_CLIENT_ID") != client_id or not env.get(f"{prefix}_CLIENT_SECRET"):
                raise SetupError(f"agent {name} exists, but .env does not hold its credentials. ThunderID shows a "
                                 "secret only once: delete this agent in the console, then run this again")
        subjects[name] = ("agent", agent["id"])

    # ---- users ----
    known = listing(http, "/users", "users")
    for name in USERS:
        user = next((u for u in known if (u.get("attributes") or {}).get("username") == name), None)
        report("user", name, user is None)
        user = user or call(http, "POST", "/users", {"ouId": ou, "type": "Person", "attributes": {
            "username": name, "email": f"{name}@example.com", "name": name, "password": new_password(name)}})
        subjects[name] = ("user", user["id"])

    # ---- roles: an existing role must match exactly, so a wider one is reported, never accepted ----
    known = listing(http, "/roles", "roles")
    for name, server, scopes, holder in (
            ("OpsGuard Administrator", "OpsGuard API", ROLE_MATRIX["administrator"], "ops-admin"),
            ("OpsGuard Developer", "OpsGuard API", ROLE_MATRIX["developer"], "ops-dev"),
            ("OpsGuard Investigator Agent", "OpsGuard MCP", [s for s in MCP_SCOPES if s != "services-restart"],
             "opsguard-investigator"),
            ("OpsGuard Recovery Agent", "OpsGuard MCP", ["services-restart"], "opsguard-recovery")):
        kind, subject = subjects[holder]
        role = find(known, name=name)
        report("role", f"{name} -> {holder}", role is None)
        if role is None:
            call(http, "POST", "/roles", {
                "name": name, "ouId": ou, "assignments": [{"type": kind, "id": subject}],
                "permissions": [{"resourceServerId": servers[server], "permissions": scopes}]})
            continue
        granted = {(p["resourceServerId"], s) for p in call(http, "GET", f"/roles/{role['id']}").get("permissions") or []
                   for s in p["permissions"]}
        holders = {(a["type"], a["id"]) for a in listing(http, f"/roles/{role['id']}/assignments", "assignments")}
        if granted != {(servers[server], s) for s in scopes} or holders != {(kind, subject)}:
            raise SetupError(f"role {name} exists with other permissions or members than docs/permissions.md. "
                             "Correct or delete it in the console, then run this again")

    # ---- dashboard app: public client, PKCE, no secret ----
    app = find(listing(http, "/applications", "applications"), name=DASHBOARD)
    report("application", DASHBOARD, app is None)
    if app is None:
        app = call(http, "POST", "/applications", {
            "name": DASHBOARD, "ouId": ou, "type": "browser", "url": "http://localhost:8001",
            "allowedUserTypes": ["Person"], "inboundAuthConfig": [{"type": "oauth2", "config": {
                "redirectUris": [CALLBACK], "grantTypes": ["authorization_code"], "responseTypes": ["code"],
                "tokenEndpointAuthMethod": "none", "publicClient": True, "pkceRequired": True}}]})
    else:
        app = call(http, "GET", f"/applications/{app['id']}")
        cfg = oauth(app)
        if not (cfg.get("pkceRequired") and cfg.get("publicClient") and cfg.get("redirectUris") == [CALLBACK]):
            raise SetupError(f"application {DASHBOARD} exists with other settings than docs/setup.md. "
                             "Correct or delete it in the console, then run this again")
    set_key(env_file, "DASHBOARD_CLIENT_ID", oauth(app)["clientId"])


def ask_new_password(username: str) -> str:
    while True:
        first = getpass.getpass(f"New password for {username} (12 characters or more): ")
        if len(first) < 12:
            print("Too short.")
        elif first != getpass.getpass("Same password again: "):
            print("The two did not match.")
        else:
            return first


def main() -> int:
    env_file = ROOT / ".env"
    if not env_file.exists():
        print("There is no .env yet. See docs/setup.md step 1.")
        return 1
    load_dotenv(env_file)
    base = os.getenv("THUNDERID_BASE_URL", "https://localhost:8090").rstrip("/")
    os.chdir(ROOT)  # THUNDERID_CA_CERT is relative to the project
    try:
        with httpx.Client(base_url=base, verify=os.environ["THUNDERID_CA_CERT"], timeout=20) as http:
            token = sign_in(http, base, "admin", getpass.getpass("ThunderID admin password: "))
            http.headers["Authorization"] = f"Bearer {token}"
            provision(http, env_file, os.environ["MCP_SERVER_URL"],
                      os.getenv("API_AUDIENCE", "http://localhost:8001/api"), ask_new_password)
    except SetupError as e:
        print(f"STOPPED: {e}")
        return 1
    except KeyError as e:
        print(f"STOPPED: {e} is missing in .env (see .env.example)")
        return 1
    except httpx.HTTPError as e:
        print(f"STOPPED: ThunderID could not be reached ({type(e).__name__}). Is it running?")
        return 1
    print("\nDone. The client IDs and agent secrets are in .env. Start (or restart) OpsGuard: uv run python opsguard.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
