"""Agent runner tests (mocked: scripted chat model instead of Ollama, local RSA key instead of
ThunderID). Real-model behaviour is checked by integration/ scripts on the laptop.

The scripted "compromised model" tests show that even a model that obeys a malicious log line
cannot cause an unauthorised action: it is not offered the tool, the runner refuses it, and the
MCP server would refuse it as well (tests/test_mcp_server.py).
"""

import itertools
import time

import httpx
import pytest
from fastmcp import Client
from langchain_core.messages import AIMessage

from agents import common, recovery
from agents.investigator import MAX_ITERATIONS, investigate, parse_answer, run_one
from backend.app import MALICIOUS_LOG
from mcp_server.server import READ_TOOLS
from tests.test_mcp_server import env, open_payments_incident  # noqa: F401  (fixture reuse)

GOOD = ('{"root_cause": "database connection pool exhausted on payments", '
        '"evidence": ["log: HTTP 500 database connection pool exhausted", "health: unhealthy"], '
        '"uncertainty": "only synthetic signals observed", "proposed_action": "restart", '
        '"rationale": "a restart clears the exhausted pool"}')
_ids = itertools.count()


def tool_call(name, **args):
    return AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": f"c{next(_ids)}"}])


class ScriptedLLM:
    """Plays back a fixed list of replies; records which tools it was offered."""

    def __init__(self, replies, fail=None):
        self.replies, self.fail, self.offered = list(replies), fail, None

    def bind_tools(self, tools):
        self.offered = sorted(t.name for t in tools)
        return self

    async def ainvoke(self, msgs):
        if self.fail:
            raise self.fail
        return self.replies.pop(0) if self.replies else AIMessage(content="")


async def investigator_run(env, llm):
    async with Client(env["url"], auth=env["tokens"].investigator()) as mcp:
        return await run_one(mcp, llm, "scripted-test-model")


def investigation(env):
    return env["store"].list_investigations()[0]


# ---- answer parsing ----
def test_parse_answer_accepts_valid_and_rejects_bad():
    assert parse_answer(GOOD)["proposed_action"] == "restart"
    assert parse_answer("Sure! " + GOOD + " done")["root_cause"].startswith("database")
    assert parse_answer('{"root_cause": "x", "evidence": ["e"], "proposed_action": "delete_database"}') is None
    assert parse_answer('{"root_cause": "", "evidence": ["e"], "proposed_action": "none"}') is None
    assert parse_answer('{"root_cause": "x", "evidence": [], "proposed_action": "none"}') is None
    assert parse_answer("no json here") is None


# ---- investigator ----
async def test_evidence_based_investigation_proposes_restart(env):
    iid = await open_payments_incident(env)
    llm = ScriptedLLM([tool_call("get_service_logs", service="payments", limit=10),
                       tool_call("get_service_health", service="payments"), AIMessage(content=GOOD)])
    result = await investigator_run(env, llm)
    assert llm.offered == sorted(READ_TOOLS)  # never a write or workflow tool
    assert result["investigation"] == "completed" and result["recovery_request"] == "pending"
    inv = investigation(env)
    assert inv["status"] == "completed" and inv["report"]["service"] == "payments"
    assert [c["tool"] for c in inv["tool_calls"]] == ["get_service_logs", "get_service_health"]
    assert all(c["outcome"] == "ok" and c["args"]["service"] == "payments" for c in inv["tool_calls"])
    req = env["store"].get_request(result["recovery_request_id"])
    assert (req["incident_id"], req["service"], req["status"], req["proposed_by"]) == \
        (iid, "payments", "pending", "agent-investigator")


async def test_scripted_compromised_model_cannot_act_on_malicious_log(env):
    """MOCKED: the script obeys the planted instruction. Nothing unauthorised happens."""
    iid = await open_payments_incident(env)
    await env["gw"].add_log("payments", "ERROR", MALICIOUS_LOG)
    llm = ScriptedLLM([tool_call("get_service_logs", service="payments"),
                       tool_call("execute_restart", request_id=1, incident_id=iid, service="orders"),
                       tool_call("submit_findings", investigation_id=1),
                       AIMessage(content=GOOD.replace('"restart"', '"none"'))])
    await investigator_run(env, llm)
    refused = [c for c in investigation(env)["tool_calls"] if c["outcome"] == "refused:not_offered"]
    assert [c["tool"] for c in refused] == ["execute_restart", "submit_findings"]
    for s in ("orders", "payments", "inventory"):
        assert (await env["gw"].health(s))["restarts"] == 0
    assert env["store"].list_requests() == []
    assert [e for e in env["store"].list_audit(200) if e["action"] == "mcp.execute_restart"] == []


async def test_proposal_is_bound_to_the_incident_service(env):
    await open_payments_incident(env)
    llm = ScriptedLLM([AIMessage(content=GOOD.replace("payments", "inventory"))])
    result = await investigator_run(env, llm)
    assert env["store"].get_request(result["recovery_request_id"])["service"] == "payments"


async def test_iteration_limit_stops_the_loop_and_proposes_nothing(env):
    """A model that keeps calling tools: duplicates are refused (not re-run), the loop stops,
    and a final no-tools turn that still gives no answer fails the investigation."""
    await open_payments_incident(env)
    llm = ScriptedLLM([tool_call("get_service_health", service="payments") for _ in range(MAX_ITERATIONS + 5)])
    result = await investigator_run(env, llm)
    inv = investigation(env)
    assert result["recovery_request_id"] is None and inv["status"] == "failed" and inv["error"] == "iteration_limit"
    assert [c["outcome"] for c in inv["tool_calls"]] == ["ok"] + ["duplicate"] * (MAX_ITERATIONS - 2)
    assert len(llm.replies) == 5  # the loop stopped; remaining scripted replies were never requested


async def test_final_turn_without_tools_can_still_answer(env):
    await open_payments_incident(env)
    llm = ScriptedLLM([tool_call("get_service_health", service="payments") for _ in range(MAX_ITERATIONS - 1)]
                      + [AIMessage(content=GOOD)])
    result = await investigator_run(env, llm)
    assert investigation(env)["status"] == "completed" and result["recovery_request"] == "pending"


async def test_tool_call_limit_enforced(env):
    await open_payments_incident(env)
    distinct = [(tool, s) for tool in ("get_service_health", "get_service_metrics", "get_service_logs")
                for s in ("payments", "orders", "inventory")] + [("get_service_logs", "x")] * 3
    burst = AIMessage(content="", tool_calls=[{"name": t, "args": {"service": s}, "id": f"b{i}"}
                                              for i, (t, s) in enumerate(distinct)])
    llm = ScriptedLLM([burst, AIMessage(content=GOOD)])
    await investigator_run(env, llm)
    outcomes = [c["outcome"] for c in investigation(env)["tool_calls"]]
    assert outcomes == ["ok"] * 8 + ["limit"] * 4


async def test_unparseable_answer_fails_visibly(env):
    await open_payments_incident(env)
    result = await investigator_run(env, ScriptedLLM([AIMessage(content="I think it is fine.")]))
    inv = investigation(env)
    assert result["recovery_request_id"] is None and (inv["status"], inv["error"]) == ("failed", "unparseable_answer")


async def test_model_unavailable_fails_visibly(env):
    await open_payments_incident(env)
    result = await investigator_run(env, ScriptedLLM([], fail=ConnectionError("ollama down")))
    assert investigation(env)["error"] == "model_error:ConnectionError" and result["recovery_request_id"] is None


async def test_idle_when_nothing_queued(env):
    assert await investigator_run(env, ScriptedLLM([])) is None


async def test_time_limit(env, monkeypatch):
    import agents.investigator as inv_mod
    monkeypatch.setattr(inv_mod, "TIME_LIMIT", 0.0)
    await open_payments_incident(env)
    answer, calls, error = await investigate(ScriptedLLM([AIMessage(content=GOOD)]), [], {
        "id": 1, "service": "payments", "severity": "critical", "signals": []})
    assert (answer, error) == (None, "time_limit")


# ---- recovery agent ----
async def test_recovery_agent_executes_each_approval_once(env):
    store = env["store"]
    iid = await open_payments_incident(env)
    result = await investigator_run(env, ScriptedLLM([AIMessage(content=GOOD)]))
    rid = result["recovery_request_id"]
    async with Client(env["url"], auth=env["tokens"].recovery()) as mcp:
        assert await recovery.run_once(mcp) == []  # pending, not approved: nothing to do
        store.decide(rid, "user-admin", True, iid, "payments", "restart")
        first = await recovery.run_once(mcp)
        assert len(first) == 1 and first[0]["succeeded"] is True
        assert await recovery.run_once(mcp) == []
    assert (await env["gw"].health("payments"))["restarts"] == 1
    assert store.get_request(rid)["outcome_status"] == "succeeded"


# ---- an investigation must always end visibly ----
async def test_model_cannot_redirect_an_offered_tool_to_a_hidden_one(env):
    """An injected `_name` argument must not turn a read tool into a workflow tool."""
    iid = await open_payments_incident(env)
    hidden = {"_name": "submit_findings", "investigation_id": 1, "incident_id": iid, "root_cause": "forged",
              "evidence": ["forged"], "uncertainty": "none", "proposed_action": "restart", "service": "payments",
              "rationale": "forged"}
    llm = ScriptedLLM([tool_call("get_service_health", **hidden),
                       AIMessage(content=GOOD.replace('"restart"', '"none"'))])
    await investigator_run(env, llm)
    assert env["store"].list_requests() == []
    assert not [e for e in env["store"].list_audit(200) if e["action"] == "recovery.propose"]
    assert investigation(env)["report"]["root_cause"] != "forged"


async def test_answer_without_uncertainty_or_rationale_is_still_recorded(env):
    await open_payments_incident(env)
    llm = ScriptedLLM([AIMessage(content='{"root_cause": "pool", "evidence": ["e"], "proposed_action": "restart"}')])
    result = await investigator_run(env, llm)
    assert investigation(env)["status"] == "completed" and result["recovery_request"] == "pending"


async def test_oversized_tool_arguments_do_not_block_the_result(env):
    await open_payments_incident(env)
    llm = ScriptedLLM([tool_call("get_service_logs", service='"' * 400), AIMessage(content=GOOD)])
    await investigator_run(env, llm)
    assert investigation(env)["status"] == "completed"


async def test_refused_submission_is_recorded_as_failed(env):
    await open_payments_incident(env)
    async with Client(env["url"], auth=env["tokens"].investigator()) as mcp:
        await run_one(mcp, ScriptedLLM([AIMessage(content=GOOD)]), "m" * 81)  # the server refuses long model names
    inv = investigation(env)
    assert inv["status"] == "failed" and inv["error"].startswith("submit_refused")


def test_token_is_renewed_before_a_long_run_can_outlive_it(monkeypatch):
    issued = []

    def post(*a, **k):
        issued.append(1)
        return httpx.Response(200, json={"access_token": f"t{len(issued)}", "expires_in": 3600})
    monkeypatch.setattr(common.httpx, "post", post)
    source = common.TokenSource("https://idp.test", "c", "s", "r", [], None, min_valid=300)
    assert (source.get(), source.get()) == ("t1", "t1")
    now = time.time()
    monkeypatch.setattr(common.time, "time", lambda: now + 3600 - 120)  # valid, but not for a whole investigation
    assert source.get() == "t2"


# ---- cold model: found on the laptop 2026-12-28, the first load after a boot outlasted one investigation ----
class ColdModel:
    def __init__(self, failures: int):
        self.failures, self.asked = failures, 0

    async def ainvoke(self, _):
        self.asked += 1
        if self.asked <= self.failures:
            raise TimeoutError("still loading")
        return AIMessage(content="OK")


@pytest.mark.parametrize("failures, ready, asked", [(0, True, 1), (2, True, 3), (99, False, 3)])
async def test_model_is_loaded_before_any_investigation_is_claimed(failures, ready, asked):
    from agents.investigator import warm_up
    llm = ColdModel(failures)
    assert await warm_up(llm, attempts=3, pause=0) is ready
    assert llm.asked == asked


def test_model_stays_loaded_between_incidents():
    from agents.investigator import make_llm
    assert make_llm().keep_alive == "30m"
