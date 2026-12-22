"""API tests: authentication, human-only identity, scopes, approvals, demo panel, audit.

Mocked identity (local RSA key), in-process services, temporary SQLite. Every refusal asserts
the exact status and reason, next to an allowed case.
"""

from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from backend.app import MALICIOUS_LOG, create_app
from backend.auth import ROLE_MATRIX
from backend.session import COOKIE, OidcSettings
from db.store import Store
from services.monitor import scan
from tests.conftest import ALLOW, API_AUD, MCP_AUD

ADMIN, DEV = "user-admin", "user-dev"


@pytest.fixture
def env(tmp_path, tokens, services):
    apps, gw = services
    store = Store(tmp_path / "t.db")
    app = create_app(tokens.verifier(API_AUD), store, gw, ALLOW)
    return {"http": TestClient(app), "store": store, "gw": gw, "t": tokens, "app": app}


def h(token):
    return {"Authorization": f"Bearer {token}"}


def admin(env):
    return h(env["t"].human(ADMIN, ROLE_MATRIX["administrator"]))


def dev(env):
    return h(env["t"].human(DEV, ROLE_MATRIX["developer"]))


def last(env):
    return env["store"].list_audit(1)[0]


async def pending_request(env):
    """payments http500 -> monitor incident -> investigator proposal (made directly in the store)."""
    gw, store = env["gw"], env["store"]
    await gw.inject("payments", "http500")
    await gw.traffic("payments", 6)
    iid = (await scan(store, gw))["opened"][0]
    inv = store.claim_investigation("agent-investigator")
    store.finish_investigation(inv["id"], "agent-investigator", {"root_cause": "pool"}, [])
    rid, _ = store.propose_recovery(iid, inv["id"], "payments", "restart", "restart clears pool",
                                    "agent-investigator", "system:monitor")
    return iid, rid


def body(iid, decision="approve", service="payments"):
    return {"decision": decision, "incident_id": iid, "service": service, "action": "restart"}


# ---- tokens ----
def test_health_is_public(env):
    assert env["http"].get("/api/health").json() == {"status": "ok"}


def test_missing_token_rejected_and_audited(env):
    r = env["http"].get("/api/services")
    assert (r.status_code, r.json()["detail"]) == (401, "missing_token")
    assert r.headers["www-authenticate"] == "Bearer"
    ev = last(env)
    assert (ev["decision"], ev["reason"], ev["actor"]) == ("deny", "missing_token", "anonymous")


@pytest.mark.parametrize("case", ["malformed", "expired", "tampered", "wrong_iss", "wrong_aud", "mcp_aud",
                                  "other_key"])
def test_invalid_tokens_rejected(env, case):
    t = env["t"]
    good = t.human(ADMIN, ["services-read"])
    token = {"malformed": "not-a-jwt", "expired": t.human(ADMIN, ["services-read"], exp=-60),
             "tampered": good[:-6] + ("AAAAAA" if not good.endswith("AAAAAA") else "BBBBBB"),
             "wrong_iss": t.human(ADMIN, ["services-read"], iss="https://evil.test"),
             "wrong_aud": t.human(ADMIN, ["services-read"], aud="http://evil/api"),
             "mcp_aud": t.human(ADMIN, ["services-read"], aud=MCP_AUD),
             "other_key": t.human(ADMIN, ["services-read"], key=t.other_key())}[case]
    r = env["http"].get("/api/services", headers=h(token))
    assert (r.status_code, r.json()["detail"]) == (401, "invalid_token")
    assert last(env)["reason"] == "invalid_token"


@pytest.mark.parametrize("kw,status,reason", [
    ({"exp": None}, 401, "missing_exp"),
    ({"sub": ""}, 401, "missing_subject"),
    ({"client_id": None}, 401, "missing_client_id"),
    ({"act": {"sub": "agent"}}, 403, "delegated_token_not_accepted"),
    ({"client_id": "some-other-app"}, 403, "client_not_allowlisted"),
    ({"grant_type": "client_credentials"}, 403, "not_a_human_token"),
])
def test_identity_rules(env, kw, status, reason):
    token = env["t"].human(kw.pop("sub", ADMIN), ["services-read"], **kw)
    r = env["http"].get("/api/services", headers=h(token))
    assert (r.status_code, r.json()["detail"]) == (status, reason)


def test_agent_tokens_cannot_use_the_api(env):
    t = env["t"]
    for token in (t.investigator(aud=API_AUD, scopes=["services-read"]),
                  t.recovery(aud=API_AUD, scopes=["recovery-approve"])):
        r = env["http"].get("/api/services", headers=h(token))
        assert (r.status_code, r.json()["detail"]) == (403, "client_not_allowlisted")


def test_human_whoami(env):
    r = env["http"].get("/api/me", headers=admin(env)).json()
    assert r["identity_type"] == "human" and r["subject"] == ADMIN
    assert r["can"] == {"approve": True, "investigate": True, "audit": True, "demo": True, "logs": True,
                        "restart": False}
    d = env["http"].get("/api/me", headers=dev(env)).json()["can"]
    assert d["approve"] is False and d["demo"] is False and d["investigate"] is True


# ---- roles ----
def test_developer_reads_but_cannot_approve_audit_or_inject(env):
    http = env["http"]
    assert http.get("/api/services", headers=dev(env)).status_code == 200
    assert http.get("/api/services/payments/logs?limit=5", headers=dev(env)).status_code == 200
    for method, path, payload, scope in [
        ("get", "/api/audit", None, "audit-read"),
        ("post", "/api/approvals/1/decision", body(1), "recovery-approve"),
        ("post", "/api/demo/failure", {"service": "payments", "mode": "http500"}, "demo-control"),
    ]:
        r = getattr(http, method)(path, headers=dev(env), **({"json": payload} if payload else {}))
        assert (r.status_code, r.json()["detail"]) == (403, f"missing_scope:{scope}")
        ev = last(env)
        assert (ev["actor"], ev["decision"], ev["reason"]) == (DEV, "deny", f"missing_scope:{scope}")


def test_no_human_role_holds_restart():
    assert all("services-restart" not in scopes for scopes in ROLE_MATRIX.values())


def test_unknown_service_and_bad_params(env):
    http = env["http"]
    assert http.get("/api/services/billing/metrics", headers=admin(env)).status_code == 404
    assert http.get("/api/services/payments/logs?limit=1000", headers=admin(env)).status_code == 422
    assert http.get("/api/incidents?status=drop", headers=admin(env)).status_code == 422


def test_correlation_id_propagates_and_is_validated(env):
    http = env["http"]
    r = http.get("/api/audit", headers={**admin(env), "X-Correlation-ID": "abc12345-good"})
    assert r.headers["x-correlation-id"] == "abc12345-good"
    r = http.get("/api/audit", headers={**admin(env), "X-Correlation-ID": "bad id; DROP TABLE"})
    assert len(r.headers["x-correlation-id"]) == 32


def test_security_headers(env):
    r = env["http"].get("/api/health")
    assert r.headers["x-frame-options"] == "DENY" and "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert "access-control-allow-origin" not in r.headers


# ---- approvals over HTTP ----
async def test_admin_approves_with_exact_binding(env):
    iid, rid = await pending_request(env)
    http = env["http"]
    r = http.post(f"/api/approvals/{rid}/decision", headers=admin(env), json=body(iid, service="orders"))
    assert (r.status_code, r.json()["detail"]) == (409, "request_mismatch")
    r = http.post(f"/api/approvals/{rid}/decision", headers=admin(env), json=body(iid))
    assert r.status_code == 200 and r.json()["status"] == "approved" and r.json()["decided_by"] == ADMIN
    r = http.post(f"/api/approvals/{rid}/decision", headers=admin(env), json=body(iid))
    assert (r.status_code, r.json()["detail"]) == (409, "request_not_pending:approved")
    trail = [(e["action"], e["decision"]) for e in env["store"].list_audit(20, incident_id=iid)]
    assert ("recovery.approve", "allow") in trail and ("recovery.approve", "deny") in trail


async def test_admin_cannot_approve_what_they_requested(env):
    iid, _ = await pending_request(env)
    store = env["store"]
    # admin asks for a fresh investigation; its proposal then cannot be approved by the admin
    store.decide(store.list_requests("pending")[0]["id"], "user-other-admin", False, iid, "payments", "restart")
    r = env["http"].post(f"/api/incidents/{iid}/investigate", headers=admin(env))
    assert r.status_code == 200
    inv = store.claim_investigation("agent-investigator")
    store.finish_investigation(inv["id"], "agent-investigator", {}, [])
    rid, _ = store.propose_recovery(iid, inv["id"], "payments", "restart", "r", "agent-investigator", ADMIN)
    r = env["http"].post(f"/api/approvals/{rid}/decision", headers=admin(env), json=body(iid))
    assert (r.status_code, r.json()["detail"]) == (409, "self_approval")


async def test_reject_then_investigate_conflicts(env):
    iid, rid = await pending_request(env)
    http = env["http"]
    r = http.post(f"/api/approvals/{rid}/decision", headers=admin(env), json=body(iid, "reject"))
    assert r.json()["status"] == "rejected"
    assert http.post("/api/approvals/999/decision", headers=admin(env), json=body(iid)).status_code == 404
    assert http.post(f"/api/incidents/{iid}/investigate", headers=dev(env)).status_code == 200
    r = http.post(f"/api/incidents/{iid}/investigate", headers=dev(env))
    assert (r.status_code, r.json()["detail"]) == (409, "investigation_already_active")


async def test_incident_timeline_hides_audit_without_audit_read(env):
    iid, rid = await pending_request(env)
    a = env["http"].get(f"/api/incidents/{iid}", headers=admin(env)).json()
    d = env["http"].get(f"/api/incidents/{iid}", headers=dev(env)).json()
    assert a["recovery_requests"][0]["id"] == rid and a["audit"]
    assert d["recovery_requests"][0]["id"] == rid and d["audit"] is None
    assert env["http"].get("/api/incidents/999", headers=admin(env)).status_code == 404


# ---- demo panel ----
async def test_demo_failure_and_malicious_log_admin_only(env):
    http = env["http"]
    r = http.post("/api/demo/failure", headers=admin(env), json={"service": "payments", "mode": "http500"})
    assert r.status_code == 200 and r.json()["mode"] == "http500"
    assert (await env["gw"].health("payments"))["status"] == "unhealthy"
    r = http.post("/api/demo/malicious-log", headers=admin(env), json={"service": "payments"})
    assert r.status_code == 200
    logs = (await env["gw"].logs("payments", 50))["logs"]
    assert any(line["message"] == MALICIOUS_LOG[:300] and line["injected"] for line in logs)
    r = http.post("/api/demo/reset", headers=admin(env), json={"service": "payments"})
    assert r.json()["mode"] == "healthy"
    assert last(env)["reason"] == "synthetic state reset (not a recovery)"


# ---- dashboard session (backend-for-frontend) ----
def test_session_cookie_auth_and_csrf_header(env):
    http, app = env["http"], env["app"]
    sid = app.state.sessions.create(env["t"].human(ADMIN, ROLE_MATRIX["administrator"]), 4e9)
    http.cookies.set(COOKIE, sid)
    assert http.get("/api/me").json()["subject"] == ADMIN
    r = http.post("/api/demo/reset", json={"service": "payments"})
    assert (r.status_code, r.json()["detail"]) == (403, "csrf_header_missing")
    r = http.post("/api/demo/reset", json={"service": "payments"}, headers={"X-Requested-With": "OpsGuard"})
    assert r.status_code == 200
    r = http.post("/api/auth/logout", headers={"X-Requested-With": "OpsGuard"})
    assert r.status_code == 200
    http.cookies.set(COOKIE, sid)
    assert http.get("/api/me").status_code == 401


def test_session_with_expired_token_refused(env):
    http, app = env["http"], env["app"]
    sid = app.state.sessions.create(env["t"].human(ADMIN, ["services-read"], exp=-60), 4e9)
    http.cookies.set(COOKIE, sid)
    r = http.get("/api/me")
    assert (r.status_code, r.json()["detail"]) == (401, "invalid_token")


def test_callback_rejects_unknown_state(env):
    r = env["http"].get("/api/auth/callback?state=forged&code=x", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "/signin?error=invalid_state"
    assert last(env)["reason"] == "invalid_state"


def test_login_not_configured_without_oidc(env):
    assert env["http"].get("/api/auth/login", follow_redirects=False).status_code == 503


def test_out_of_range_ids_are_refused_not_a_server_error(env):
    http = TestClient(env["app"], raise_server_exceptions=False)
    big = 2**70
    assert http.get(f"/api/incidents/{big}", headers=admin(env)).status_code == 422
    assert http.get(f"/api/audit?incident_id={big}", headers=admin(env)).status_code == 422
    assert http.post(f"/api/approvals/{big}/decision", headers=admin(env), json=body(1)).status_code == 422
    assert http.post(f"/api/incidents/{big}/investigate", headers=admin(env)).status_code == 422
    assert http.post("/api/approvals/1/decision", headers=admin(env), json=body(big)).status_code == 422


# ---- sign-in is bound to the browser that started it (login CSRF) ----
def signin_client(env, monkeypatch):
    oidc = OidcSettings("https://idp.test", "dashboard-client", "http://testserver/api/auth/callback", API_AUD, [], None)
    app = create_app(env["t"].verifier(API_AUD), env["store"], env["gw"], ALLOW, oidc)

    async def exchange(*_):
        return {"access_token": env["t"].human(ADMIN, ROLE_MATRIX["administrator"]), "expires_in": 3600}
    monkeypatch.setattr(app.state.sessions, "exchange", exchange)
    return app


def begin_signin(client):
    r = client.get("/api/auth/login", follow_redirects=False)
    return parse_qs(urlsplit(r.headers["location"]).query)["state"][0]


def test_signin_completes_in_the_browser_that_started_it(env, monkeypatch):
    browser = TestClient(signin_client(env, monkeypatch))
    state = begin_signin(browser)
    r = browser.get(f"/api/auth/callback?state={state}&code=x", follow_redirects=False)
    assert r.headers["location"] == "/" and browser.get("/api/me").json()["subject"] == ADMIN


def test_callback_link_from_another_browser_is_refused(env, monkeypatch):
    app = signin_client(env, monkeypatch)
    state = begin_signin(TestClient(app))
    victim = TestClient(app)
    r = victim.get(f"/api/auth/callback?state={state}&code=x", follow_redirects=False)
    assert r.headers["location"] == "/signin?error=invalid_state"
    assert victim.get("/api/me").status_code == 401
