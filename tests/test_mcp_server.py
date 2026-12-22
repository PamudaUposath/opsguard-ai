"""MCP server tests (mocked identity: local RSA key, in-process services, temp SQLite).

Every refusal asserts the exact status or reason, and each group has an allowed case, so a
crash or network error can never count as a pass.
"""

import httpx
import pytest
from fastmcp import Client

from db.store import Store
from mcp_server.server import READ_TOOLS, AuditRejections, build_server
from services.monitor import scan
from tests.conftest import ALLOW, ISS, MCP_AUD, ServerThread, free_port

INVESTIGATOR_TOOLS = {*READ_TOOLS, "claim_investigation", "submit_findings"}
RECOVERY_TOOLS = {"list_approved_recoveries", "execute_restart"}


@pytest.fixture
def env(tmp_path, tokens, services):
    apps, gw = services
    store = Store(tmp_path / "t.db")
    port = free_port()  # known before building, for the protected-resource metadata URL
    mcp = build_server(tokens.verifier(MCP_AUD), ISS, f"http://127.0.0.1:{port}", store, gw, ALLOW)
    with ServerThread(AuditRejections(mcp.http_app(), store), port):
        yield {"url": f"http://127.0.0.1:{port}/mcp", "store": store, "gw": gw, "apps": apps, "tokens": tokens}


def initialize(url, token=None):
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "t", "version": "0"}}}
    return httpx.post(url, json=body, headers=headers, timeout=10)


async def call(url, token, tool, args=None):
    async with Client(url, auth=token) as c:
        res = await c.call_tool(tool, args or {}, raise_on_error=False)
        text = " ".join(getattr(x, "text", "") for x in res.content)
        return res.is_error, (text if res.is_error else res.data)


async def tool_names(url, token):
    async with Client(url, auth=token) as c:
        return {t.name for t in await c.list_tools()}


async def open_payments_incident(env):
    """Inject http500 into payments, generate traffic, and let the monitor open the incident."""
    await env["gw"].inject("payments", "http500")
    await env["gw"].traffic("payments", 6)
    opened = (await scan(env["store"], env["gw"]))["opened"]
    assert len(opened) == 1
    return opened[0]


# ---- HTTP layer: token verification ----
def test_valid_agent_token_accepted(env):
    assert initialize(env["url"], env["tokens"].investigator()).status_code == 200


@pytest.mark.parametrize("case", ["missing", "malformed", "expired", "tampered", "wrong_iss", "wrong_aud",
                                  "other_key", "api_audience"])
def test_bad_tokens_rejected_with_401_and_audited(env, case):
    t = env["tokens"]
    good = t.investigator()
    token = {"missing": None, "malformed": "not-a-jwt", "expired": t.investigator(exp=-60),
             "tampered": good[:-6] + ("AAAAAA" if not good.endswith("AAAAAA") else "BBBBBB"),
             "wrong_iss": t.investigator(iss="https://evil.test"), "wrong_aud": t.investigator(aud="http://evil/mcp"),
             "other_key": t.investigator(key=t.other_key()),
             "api_audience": t.investigator(aud="http://localhost:8001/api")}[case]
    r = initialize(env["url"], token)
    assert r.status_code == 401
    assert "resource_metadata" in r.headers.get("www-authenticate", "")
    ev = env["store"].list_audit(1)[0]
    assert (ev["decision"], ev["reason"]) == ("deny", "missing_token" if case == "missing" else "invalid_token")


# ---- identity layer: claims JWTVerifier does not check ----
@pytest.mark.parametrize("kw,reason", [
    ({"exp": None}, "missing_exp"),
    ({"client_id": None}, "missing_client_id"),
    ({"act": {"sub": "user-9"}}, "delegated_token_not_accepted"),
    ({"client_id": "unknown-client"}, "agent_not_allowlisted"),
    ({"grant_type": "authorization_code"}, "not_an_agent_token"),
    ({"client_id": "dashboard-client", "grant_type": "authorization_code"}, "not_an_agent_token"),
])
async def test_identity_rules_refuse_tool_calls(env, kw, reason):
    token = env["tokens"].investigator(**kw)
    assert await tool_names(env["url"], token) == set()
    assert await call(env["url"], token, "get_service_health", {"service": "payments"}) == \
        (True, f"denied: {reason}")
    ev = env["store"].list_audit(1)[0]
    assert (ev["action"], ev["decision"], ev["reason"]) == ("mcp.get_service_health", "deny", reason)


async def test_missing_subject_refused(env):
    token = env["tokens"].investigator(sub="")
    assert await call(env["url"], token, "get_service_health", {"service": "payments"}) == \
        (True, "denied: missing_subject")


# ---- tool policy: who can see and call what ----
async def test_each_agent_sees_only_its_tools(env):
    t = env["tokens"]
    assert await tool_names(env["url"], t.investigator()) == INVESTIGATOR_TOOLS
    assert await tool_names(env["url"], t.recovery()) == RECOVERY_TOOLS


async def test_investigator_reads_are_allowed_and_audited(env):
    ok_err, data = await call(env["url"], env["tokens"].investigator(), "get_service_health", {"service": "payments"})
    assert ok_err is False and data["service"] == "payments" and data["synthetic"] is True
    ev = env["store"].list_audit(1)[0]
    assert (ev["actor"], ev["actor_type"], ev["decision"], ev["reason"]) == \
        ("agent-investigator", "investigator", "allow", "scope:services-read")


async def test_investigator_restart_denied_even_with_restart_scope(env):
    """Holding the scope is not enough: the identity must be the recovery agent."""
    iid = await open_payments_incident(env)
    token = env["tokens"].investigator(scopes=["services-restart", "services-read"])
    assert await call(env["url"], token, "execute_restart", {"request_id": 1, "incident_id": iid,
                                                             "service": "payments"}) == \
        (True, "denied: identity_not_permitted:investigator")
    assert (await env["gw"].health("payments"))["restarts"] == 0
    ev = env["store"].list_audit(1)[0]
    assert (ev["action"], ev["decision"]) == ("mcp.execute_restart", "deny")


async def test_recovery_agent_cannot_read_logs(env):
    assert await call(env["url"], env["tokens"].recovery(scopes=["services-restart", "logs-read"]),
                      "get_service_logs", {"service": "payments"}) == (True, "denied: identity_not_permitted:recovery")


async def test_missing_scope_refused(env):
    token = env["tokens"].investigator(scopes=["services-read"])
    assert await call(env["url"], token, "get_service_logs", {"service": "payments"}) == \
        (True, "denied: missing_scope:logs-read")
    ok_err, _ = await call(env["url"], token, "get_service_metrics", {"service": "payments"})
    assert ok_err is False


async def test_recovery_without_restart_scope_refused(env):
    assert await call(env["url"], env["tokens"].recovery(scopes=[]), "list_approved_recoveries") == \
        (True, "denied: missing_scope:services-restart")


async def test_tool_arguments_are_validated(env):
    token = env["tokens"].investigator()
    is_err, _ = await call(env["url"], token, "get_service_health", {"service": "billing"})
    assert is_err
    is_err, _ = await call(env["url"], token, "get_service_logs", {"service": "payments", "limit": 1000})
    assert is_err


# ---- the workflow: propose -> approve -> execute once -> verify ----
async def submit(env, inv, iid, action="restart", service="payments"):
    return await call(env["url"], env["tokens"].investigator(), "submit_findings", {
        "investigation_id": inv, "incident_id": iid, "root_cause": "database connection pool exhausted",
        "evidence": ["HTTP 500 database connection pool exhausted", "error_rate 1.0"],
        "uncertainty": "single failure mode observed", "proposed_action": action, "service": service,
        "rationale": "restart clears the exhausted pool"})


async def test_full_recovery_workflow_with_replay_refused(env):
    store, t, url = env["store"], env["tokens"], env["url"]
    iid = await open_payments_incident(env)
    err, job = await call(url, t.investigator(), "claim_investigation")
    assert not err and job["incident_id"] == iid
    err, res = await submit(env, job["investigation_id"], iid)
    assert not err and res["recovery_request"] == "pending"
    rid = res["recovery_request_id"]

    args = {"request_id": rid, "incident_id": iid, "service": "payments"}
    assert await call(url, t.recovery(), "execute_restart", args) == (True, "denied: approval_not_granted")
    assert store.decide(rid, "user-admin", True, iid, "payments", "restart") == (True, "approved")
    err, approved = await call(url, t.recovery(), "list_approved_recoveries")
    assert [r["id"] for r in approved["approved"]] == [rid]

    err, out = await call(url, t.recovery(), "execute_restart", args)
    assert not err and out["succeeded"] is True
    assert out["verification"] == {"healthy": True, "health_status": "healthy",
                                   "probe_status_codes": [200, 200, 200], "restarts": 1}
    assert await call(url, t.recovery(), "execute_restart", args) == (True, "denied: approval_already_used")
    assert (await env["gw"].health("payments"))["restarts"] == 1  # replay restarted nothing

    assert (await scan(store, env["gw"]))["resolved"] == [iid]
    assert "verified" in store.get_incident(iid)["resolution"]
    trail = [(e["action"], e["decision"]) for e in reversed(store.list_audit(200, incident_id=iid))]
    for step in [("incident.opened", "allow"), ("recovery.propose", "allow"),
                 ("recovery.consume_approval", "deny"), ("recovery.consume_approval", "allow"),
                 ("recovery.restart", "allow"), ("incident.resolved", "allow")]:
        assert step in trail


async def test_restart_with_approval_for_other_service_refused(env):
    store, t = env["store"], env["tokens"]
    iid = await open_payments_incident(env)
    _, job = await call(env["url"], t.investigator(), "claim_investigation")
    _, res = await submit(env, job["investigation_id"], iid)
    rid = res["recovery_request_id"]
    store.decide(rid, "user-admin", True, iid, "payments", "restart")
    assert await call(env["url"], t.recovery(), "execute_restart",
                      {"request_id": rid, "incident_id": iid, "service": "orders"}) == \
        (True, "denied: approval_mismatch")
    assert (await env["gw"].health("orders"))["restarts"] == 0


async def test_investigator_cannot_propose_for_another_service(env):
    iid = await open_payments_incident(env)
    _, job = await call(env["url"], env["tokens"].investigator(), "claim_investigation")
    err, res = await submit(env, job["investigation_id"], iid, service="orders")
    assert not err and res["recovery_request_id"] is None
    assert res["recovery_request"] == "service_does_not_match_incident"


async def test_no_action_proposal_opens_no_request(env):
    iid = await open_payments_incident(env)
    _, job = await call(env["url"], env["tokens"].investigator(), "claim_investigation")
    err, res = await submit(env, job["investigation_id"], iid, action="none")
    assert not err and res == {"investigation": "completed", "recovery_request_id": None}
    assert env["store"].list_requests() == []


# ---- LangChain bridge (ported from the M0 test_mcp_auth.py) ----
async def test_langchain_bridge_wraps_only_permitted_tools(env):
    from mcp_server.langchain_bridge import load_mcp_tools

    async with Client(env["url"], auth=env["tokens"].investigator(scopes=["services-read"])) as c:
        tools = {t.name: t for t in await load_mcp_tools(c)}
        assert set(tools) == {"get_service_health", "get_service_metrics"}
        out = await tools["get_service_health"].ainvoke({"service": "payments"})
        assert '"service": "payments"' in out


# ---- monitor and audit ----
async def test_monitor_waits_for_a_restart_that_is_still_being_verified(env):
    """Resolving between restart and verification would record 'without a recovery action'."""
    store = env["store"]
    iid = await open_payments_incident(env)
    rid, _ = store.propose_recovery(iid, None, "payments", "restart", "r", "agent-investigator", "system:monitor")
    store.decide(rid, "user-admin", True, iid, "payments", "restart")
    store.consume_approval(rid, "agent-recovery", iid, "payments", "restart")
    await env["gw"].restart("payments")
    assert (await scan(store, env["gw"]))["resolved"] == []
    store.record_outcome(rid, "agent-recovery", True, {})
    assert (await scan(store, env["gw"]))["resolved"] == [iid]
    assert f"request {rid}, verified" in store.get_incident(iid)["resolution"]


async def test_idle_agent_polling_does_not_flood_the_audit_log(env):
    store, t = env["store"], env["tokens"]
    for _ in range(3):
        assert not (await call(env["url"], t.investigator(), "claim_investigation"))[0]
        assert not (await call(env["url"], t.recovery(), "list_approved_recoveries"))[0]
    assert store.list_audit() == []
    await call(env["url"], t.recovery(scopes=[]), "list_approved_recoveries")  # denials are always recorded
    assert store.list_audit()[0]["decision"] == "deny"
    await open_payments_incident(env)
    await call(env["url"], t.investigator(), "claim_investigation")  # so is a poll that finds work
    assert (store.list_audit()[0]["action"], store.list_audit()[0]["decision"]) == ("mcp.claim_investigation", "allow")


async def test_out_of_range_incident_id_is_denied_and_audited(env):
    res = await call(env["url"], env["tokens"].investigator(), "execute_restart",
                     {"request_id": 1, "incident_id": 2**70, "service": "payments"})
    assert res == (True, "denied: identity_not_permitted:investigator")
    assert env["store"].list_audit()[0]["action"] == "mcp.execute_restart"
