"""scripts/setup_identities.py against an in-memory stand-in for ThunderID's management API (mocked)."""

import json
import re

import httpx
import pytest
from dotenv import dotenv_values

from backend.auth import ROLE_MATRIX
from scripts.setup_identities import AGENTS, SetupError, provision, sign_in

MCP, API = "http://localhost:8000/mcp", "http://localhost:8001/api"
KEYS = {"organization-units": "organizationUnits", "resource-servers": "resourceServers"}


class FakeThunderID:
    def __init__(self):
        self.data = {"organization-units": [{"id": "ou1", "handle": "default"}]}
        self.writes: list[str] = []
        self.http = httpx.Client(base_url="https://idp.test", transport=httpx.MockTransport(self.handle))

    def handle(self, req: httpx.Request) -> httpx.Response:
        path = req.url.path.strip("/")
        if req.method == "GET":
            parent, _, last = path.rpartition("/")
            if path not in self.data and (item := next((i for i in self.data.get(parent, []) if i["id"] == last), None)):
                return httpx.Response(200, json=self.public(item))
            items = self.data.get(path, [])
            if last == "assignments":
                items = next(r for r in self.data["roles"] if r["id"] == parent.split("/")[1])["assignments"]
            offset = int(req.url.params["offset"])
            page = [self.public(i) for i in items[offset:offset + 2]]  # small pages: paging must work
            return httpx.Response(200, json={"totalResults": len(items), KEYS.get(path, last): page})
        self.writes.append(path)
        body = json.loads(req.content)
        item = {**body, "id": f"{path.split('/')[-1]}-{len(self.data.get(path, [])) + 1}"}
        if path.endswith("/actions"):
            item["permission"] = body["handle"]
        for cfg in body.get("inboundAuthConfig", []):
            cfg["config"]["clientId"] = f"client-{item['id']}"
            if not cfg["config"].get("publicClient"):
                cfg["config"]["clientSecret"] = f"SECRET-{item['id']}"
        self.data.setdefault(path, []).append(item)
        return httpx.Response(201, json=item)

    @staticmethod
    def public(item: dict) -> dict:
        """Like ThunderID: a client secret is returned only by the request that creates it."""
        return json.loads(re.sub(r', "clientSecret": "[^"]*"', "", json.dumps(item)))


@pytest.fixture
def idp():
    return FakeThunderID()


@pytest.fixture
def env(tmp_path):
    f = tmp_path / ".env"
    f.write_text("# my note\nSERVICES_CONTROL_TOKEN=keep-this\nINVESTIGATOR_CLIENT_ID=\n", encoding="utf-8")
    return f


def run(idp, env, out=None):
    provision(idp.http, env, MCP, API, lambda user: f"PASSWORD-{user}", (out if out is not None else []).append)


def test_creates_every_identity_with_the_documented_permissions(idp, env):
    run(idp, env)
    server = {r["identifier"]: r["id"] for r in idp.data["resource-servers"]}
    granted = {r["name"]: [(p["resourceServerId"], sorted(p["permissions"])) for p in r["permissions"]]
               for r in idp.data["roles"]}
    assert granted == {
        "OpsGuard Administrator": [(server[API], sorted(ROLE_MATRIX["administrator"]))],
        "OpsGuard Developer": [(server[API], sorted(ROLE_MATRIX["developer"]))],
        "OpsGuard Investigator Agent": [(server[MCP], ["incidents-read", "investigation-submit", "logs-read", "services-read"])],
        "OpsGuard Recovery Agent": [(server[MCP], ["services-restart"])]}
    app = idp.data["applications"][0]["inboundAuthConfig"][0]["config"]
    assert app["publicClient"] and app["pkceRequired"] and "clientSecret" not in app


def test_secrets_go_to_env_only_and_other_lines_survive(idp, env):
    out: list[str] = []
    run(idp, env, out)
    values = dotenv_values(env)
    assert all(values[f"{p}_CLIENT_SECRET"].startswith("SECRET-") for p in AGENTS.values())
    assert values["DASHBOARD_CLIENT_ID"] and values["SERVICES_CONTROL_TOKEN"] == "keep-this"
    assert "# my note" in env.read_text(encoding="utf-8")
    assert not re.search("SECRET|PASSWORD", " ".join(out))


def test_second_run_changes_nothing(idp, env):
    run(idp, env)
    before, idp.writes = env.read_text(encoding="utf-8"), []
    run(idp, env)
    assert idp.writes == [] and env.read_text(encoding="utf-8") == before


@pytest.mark.parametrize("change", ["permission", "member"])
def test_a_wider_existing_role_is_refused(idp, env, change):
    run(idp, env)
    role = next(r for r in idp.data["roles"] if r["name"] == "OpsGuard Investigator Agent")
    if change == "permission":
        role["permissions"][0]["permissions"].append("services-restart")
    else:
        role["assignments"].append({"type": "user", "id": "someone-else"})
    with pytest.raises(SetupError, match="other permissions or members"):
        run(idp, env)


def test_existing_agent_without_its_secret_is_reported(idp, env, tmp_path):
    run(idp, env)
    empty = tmp_path / "other.env"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(SetupError, match="shows a secret only once"):
        run(idp, empty)


def test_wrong_admin_password_is_refused_without_repeating_it():
    def handle(req):
        if req.url.path == "/oauth2/authorize":
            return httpx.Response(302, headers={"location": "https://idp.test/gate/signin?authId=a&executionId=e"})
        return httpx.Response(200, json={"flowStatus": "INCOMPLETE", "challengeToken": "c"})
    http = httpx.Client(base_url="https://idp.test", transport=httpx.MockTransport(handle))
    with pytest.raises(SetupError) as e:
        sign_in(http, "https://idp.test", "admin", "hunter2-secret")
    assert "hunter2" not in str(e.value)
