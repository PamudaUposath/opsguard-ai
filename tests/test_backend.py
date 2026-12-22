"""Backend tests: authentication, scope authorisation, audit, incident persistence (mocked identity)."""

import httpx
import pytest
from fastapi.testclient import TestClient
from fastmcp.server.auth.providers.jwt import JWTVerifier, RSAKeyPair

from backend.app import create_app
from backend.auth import ROLE_MATRIX
from backend.db import Database
from services.app import SERVICES, create_app as create_service

ISS, AUD = "https://idp.test", "http://localhost:8001/api"
CTL = {"X-Control-Token": "test-control-token-0123456789"}


@pytest.fixture
def env():
    keys = RSAKeyPair.generate()
    verifier = JWTVerifier(public_key=keys.public_key, issuer=ISS, audience=AUD)
    svc_apps = {n: create_service(n, CTL["X-Control-Token"], slow_seconds=0.05) for n in SERVICES}
    clients = {n: httpx.AsyncClient(transport=httpx.ASGITransport(app=a), base_url="http://svc")
               for n, a in svc_apps.items()}
    db = Database(":memory:")
    http = TestClient(create_app(verifier, db, clients))
    svc = {n: TestClient(a) for n, a in svc_apps.items()}  # direct handles to inject failures
    return keys, db, http, svc


def tok(keys, scopes, aud=AUD, iss=ISS, exp=3600, **claims):
    return keys.create_token(subject="user-1", issuer=iss, audience=aud, scopes=scopes,
                             expires_in_seconds=exp, additional_claims=claims or None)


def auth(t):
    return {"Authorization": f"Bearer {t}"}


def test_health_is_public(env):
    _, _, http, _ = env
    assert http.get("/api/health").json() == {"status": "ok"}


def test_missing_token_rejected_and_audited(env):
    _, db, http, _ = env
    r = http.get("/api/services")
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
    ev = db.list_audit(1)[0]
    assert ev["decision"] == "deny" and ev["reason"] == "missing_token" and ev["actor"] == "anonymous"


@pytest.mark.parametrize("case", ["garbage", "wrong_aud", "mcp_aud", "wrong_iss", "expired", "other_key"])
def test_invalid_tokens_rejected(env, case):
    keys, db, http, _ = env
    t = {"garbage": lambda: "not-a-jwt",
         "wrong_aud": lambda: tok(keys, ["services-read"], aud="http://evil/api"),
         "mcp_aud": lambda: tok(keys, ["services-read"], aud="http://localhost:8000/mcp"),
         "wrong_iss": lambda: tok(keys, ["services-read"], iss="https://evil"),
         "expired": lambda: tok(keys, ["services-read"], exp=-60),
         "other_key": lambda: tok(RSAKeyPair.generate(), ["services-read"])}[case]()
    assert http.get("/api/services", headers=auth(t)).status_code == 401
    assert db.list_audit(1)[0]["reason"] == "invalid_token"


def test_viewer_can_read_but_not_logs_or_audit(env):
    keys, db, http, _ = env
    h = auth(tok(keys, ROLE_MATRIX["viewer"]))
    assert http.get("/api/services", headers=h).status_code == 200
    assert http.get("/api/services/payments/metrics", headers=h).status_code == 200
    assert http.get("/api/incidents", headers=h).status_code == 200
    r = http.get("/api/services/payments/logs", headers=h)
    assert r.status_code == 403
    assert http.get("/api/audit", headers=h).status_code == 403
    ev = db.list_audit(1)[0]
    assert ev["decision"] == "deny" and ev["reason"] == "missing_scope:audit-read" and ev["actor"] == "user-1"


def test_developer_reads_logs_but_not_audit(env):
    keys, _, http, _ = env
    h = auth(tok(keys, ROLE_MATRIX["developer"]))
    assert http.get("/api/services/payments/logs?limit=5", headers=h).status_code == 200
    assert http.get("/api/audit", headers=h).status_code == 403


def test_admin_reads_audit(env):
    keys, _, http, _ = env
    h = auth(tok(keys, ROLE_MATRIX["admin"]))
    r = http.get("/api/audit", headers=h)
    assert r.status_code == 200 and r.json()["events"][0]["decision"] == "allow"


def test_scope_in_other_resource_does_not_grant_access(env):
    keys, _, http, _ = env
    assert http.get("/api/audit", headers=auth(tok(keys, ["services-restart", "openid"]))).status_code == 403


def test_actor_type_and_whoami(env):
    keys, _, http, _ = env
    human = http.get("/api/me", headers=auth(tok(keys, ["openid"]))).json()
    agent = http.get("/api/me", headers=auth(tok(keys, ["services-read"], grant_type="client_credentials"))).json()
    assert human["actor_type"] == "human" and agent["actor_type"] == "agent"
    assert agent["scopes"] == ["services-read"]


def test_correlation_id_propagates_and_is_validated(env):
    keys, db, http, _ = env
    h = auth(tok(keys, ["services-read"]))
    r = http.get("/api/services", headers={**h, "X-Correlation-ID": "abc12345-good"})
    assert r.headers["x-correlation-id"] == "abc12345-good"
    assert db.list_audit(1)[0]["correlation_id"] == "abc12345-good"
    r = http.get("/api/services", headers={**h, "X-Correlation-ID": "bad id; DROP TABLE"})
    assert r.headers["x-correlation-id"] != "bad id; DROP TABLE" and len(r.headers["x-correlation-id"]) == 32


def test_unknown_service_and_bad_params(env):
    keys, _, http, _ = env
    h = auth(tok(keys, ROLE_MATRIX["admin"]))
    assert http.get("/api/services/billing/metrics", headers=h).status_code == 404
    assert http.get("/api/services/payments/logs?limit=1000", headers=h).status_code == 422
    assert http.get("/api/incidents?status=drop", headers=h).status_code == 422


def test_scan_lifecycle_persists_without_duplicates(env):
    keys, db, http, svc = env
    h = auth(tok(keys, ROLE_MATRIX["viewer"]))
    assert http.post("/api/incidents/scan", headers=h).json() == {"opened": [], "resolved": []}
    svc["payments"].post("/control/fail", json={"mode": "http500"}, headers=CTL)
    for _ in range(6):
        svc["payments"].get("/work")
    first = http.post("/api/incidents/scan", headers=h).json()
    assert len(first["opened"]) == 1
    assert http.post("/api/incidents/scan", headers=h).json()["opened"] == []  # no duplicate
    inc = http.get("/api/incidents?status=open", headers=h).json()["incidents"]
    assert len(inc) == 1 and inc[0]["service"] == "payments" and inc[0]["severity"] == "critical"
    svc["payments"].post("/control/restart", headers=CTL)
    assert http.post("/api/incidents/scan", headers=h).json()["resolved"] == [inc[0]["id"]]
    assert http.get("/api/incidents?status=open", headers=h).json()["incidents"] == []
    actions = [e["action"] for e in db.list_audit(50)]
    assert "incident.opened" in actions and "incident.resolved" in actions


def test_incidents_persist_in_sqlite_file(tmp_path):
    p = str(tmp_path / "x" / "t.db")
    a = Database(p)
    iid = a.create_incident("orders", "high", "s", [{"signal": "x"}])
    assert Database(p).open_incident("orders")["id"] == iid
