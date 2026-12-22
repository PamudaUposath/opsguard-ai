"""SQLite store tests (temporary files; no server needed). Mocked: no identity provider involved."""

import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from db.store import SCHEMA_V0, Store
from services.detector import build_incident

ADMIN, DEV, INVESTIGATOR, RECOVERY = "user-admin", "user-dev", "agent-investigator", "agent-recovery"


def incident(service="payments"):
    return build_incident(service, [{"signal": "high_error_rate", "value": 1.0, "threshold": 0.5}])


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "new-folder" / "test.db")


def proposed(store, service="payments", ttl=None):
    """An open incident with a pending restart request proposed by the investigator."""
    if ttl:
        store.approval_ttl = ttl
    iid, _ = store.save_incident(incident(service))
    rid, reason = store.propose_recovery(iid, None, service, "restart", "pool exhausted", INVESTIGATOR,
                                         "system:monitor")
    assert reason == "pending"
    return iid, rid


def approved(store, **kw):
    iid, rid = proposed(store, **kw)
    assert store.decide(rid, ADMIN, True, iid, "payments", "restart") == (True, "approved")
    return iid, rid


# ---- incidents ----
def test_saved_incident_survives_reconnect(store):
    new_id, created = store.save_incident(incident())
    row = Store(store.path).list_incidents()[0]
    assert created and row["id"] == new_id and row["severity"] == "critical" and row["status"] == "open"
    assert row["signals"] == incident()["signals"]


def test_one_open_incident_per_service(store):
    first, _ = store.save_incident(incident())
    assert store.save_incident(incident()) == (first, False)
    assert store.save_incident(incident("orders"))[0] != first
    assert store.resolve_incident(first, "recovered") and not store.resolve_incident(first, "again")
    assert store.save_incident(incident())[0] != first
    assert len(store.list_incidents()) == 3
    assert store.get_incident(first)["resolution"] == "recovered"


def test_error_rolls_back(store):
    store.save_incident(incident())
    with pytest.raises(sqlite3.IntegrityError):
        with store._tx() as c:
            c.execute("DELETE FROM investigations")
            c.execute("INSERT INTO incidents (service) VALUES ('orders')")
    assert len(store.list_incidents()) == 1


def test_migrates_v0_file_and_backs_it_up(tmp_path):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as c:
        c.executescript(SCHEMA_V0)
        c.execute("INSERT INTO incidents (service, severity, summary, signals, created_at)"
                  " VALUES ('orders', 'high', 's', '[]', '2026-12-16T00:00:00+00:00')")
    s = Store(path)
    assert s.list_incidents()[0]["updated_at"] == "2026-12-16T00:00:00+00:00"
    backups = list((tmp_path / "backups").glob("old-v0-*.db"))
    assert len(backups) == 1
    with sqlite3.connect(backups[0]) as c:
        assert c.execute("SELECT count(*) FROM incidents").fetchone()[0] == 1
    Store(path)  # already current: no second backup
    assert len(list((tmp_path / "backups").glob("*.db"))) == 1


def test_refuses_newer_schema(tmp_path):
    path = tmp_path / "future.db"
    with sqlite3.connect(path) as c:
        c.execute("PRAGMA user_version = 99")
    with pytest.raises(RuntimeError, match="newer"):
        Store(path)


# ---- audit is append-only ----
def test_audit_is_append_only(store):
    store.audit("cid12345", ADMIN, "human", "x", "t", "allow", "ok")
    for sql in ("UPDATE audit_events SET decision = 'deny'", "DELETE FROM audit_events"):
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            with store._tx() as c:
                c.execute(sql)
    assert store.list_audit()[0]["decision"] == "allow"


# ---- investigations ----
def test_investigation_queue_claim_finish(store):
    iid, _ = store.save_incident(incident())
    inv, reason = store.queue_investigation(iid, "system:monitor")
    assert reason == "queued"
    assert store.queue_investigation(iid, DEV) == (None, "investigation_already_active")
    claimed = store.claim_investigation(INVESTIGATOR)
    assert claimed["id"] == inv and claimed["status"] == "running"
    assert store.claim_investigation(INVESTIGATOR) is None
    assert store.finish_investigation(inv, "someone-else", {}, []) == (False, "investigation_claimed_by_other_agent")
    report = {"root_cause": "db pool", "evidence": ["log"], "uncertainty": "low"}
    assert store.finish_investigation(inv, INVESTIGATOR, report, [{"tool": "get_service_logs"}]) == (True, "completed")
    assert store.get_investigation(inv)["report"] == report
    assert store.finish_investigation(inv, INVESTIGATOR, report, []) == (False, "investigation_not_running:completed")


def test_investigation_refused_for_resolved_or_missing_incident(store):
    iid, _ = store.save_incident(incident())
    store.resolve_incident(iid, "x")
    assert store.queue_investigation(iid, DEV) == (None, "incident_not_open")
    assert store.queue_investigation(999, DEV) == (None, "incident_not_found")


# ---- proposals ----
@pytest.mark.parametrize("service,action,reason", [("orders", "restart", "service_does_not_match_incident"),
                                                   ("payments", "delete_database", "action_not_allowed")])
def test_proposal_must_match_incident_and_allowed_action(store, service, action, reason):
    iid, _ = store.save_incident(incident())
    assert store.propose_recovery(iid, None, service, action, "r", INVESTIGATOR, "m") == (None, reason)


def test_only_one_open_request_per_incident(store):
    iid, _ = proposed(store)
    assert store.propose_recovery(iid, None, "payments", "restart", "r", INVESTIGATOR, "m") == \
        (None, "recovery_request_already_open")


# ---- approvals ----
def test_admin_approves_then_recovery_consumes_once(store):
    iid, rid = approved(store)
    assert store.list_requests("approved")[0]["id"] == rid
    assert store.consume_approval(rid, RECOVERY, iid, "payments", "restart") == (True, "consumed")
    assert store.consume_approval(rid, RECOVERY, iid, "payments", "restart") == (False, "approval_already_used")
    assert store.record_outcome(rid, RECOVERY, True, {"health": "healthy"})
    assert not store.record_outcome(rid, RECOVERY, True, {})  # outcome written once
    assert store.get_request(rid)["outcome_status"] == "succeeded"


@pytest.mark.parametrize("approver", [INVESTIGATOR, "system:monitor", RECOVERY])
def test_self_approval_refused(store, approver):
    iid, rid = proposed(store)
    ok = store.decide(rid, approver, True, iid, "payments", "restart", forbidden_approvers=frozenset({RECOVERY}))
    assert ok == (False, "self_approval")
    assert store.get_request(rid)["status"] == "pending"


@pytest.mark.parametrize("change", ["incident", "service", "action"])
def test_decision_on_changed_request_refused(store, change):
    iid, rid = proposed(store)
    args = {"incident_id": iid, "service": "payments", "action": "restart"}
    args[{"incident": "incident_id", "service": "service", "action": "action"}[change]] = \
        {"incident": iid + 1, "service": "orders", "action": "delete_database"}[change]
    assert store.decide(rid, ADMIN, True, **args) == (False, "request_mismatch")


def test_decided_request_cannot_be_decided_again(store):
    iid, rid = proposed(store)
    assert store.decide(rid, ADMIN, False, iid, "payments", "restart", "not now") == (True, "rejected")
    assert store.decide(rid, ADMIN, True, iid, "payments", "restart") == (False, "request_not_pending:rejected")


def test_rejected_approval_cannot_be_used(store):
    iid, rid = proposed(store)
    store.decide(rid, ADMIN, False, iid, "payments", "restart")
    assert store.consume_approval(rid, RECOVERY, iid, "payments", "restart") == (False, "approval_rejected")


def test_pending_request_cannot_be_used(store):
    iid, rid = proposed(store)
    assert store.consume_approval(rid, RECOVERY, iid, "payments", "restart") == (False, "approval_not_granted")


def test_expired_approval_refused(store):
    iid, rid = approved(store, ttl=1)
    time.sleep(1.1)
    assert store.get_request(rid)["status"] == "expired"
    assert store.consume_approval(rid, RECOVERY, iid, "payments", "restart") == (False, "approval_expired")
    assert store.list_requests("expired")[0]["id"] == rid and store.list_requests("approved") == []


@pytest.mark.parametrize("change", ["incident", "service", "action"])
def test_approval_for_changed_target_refused(store, change):
    iid, rid = approved(store)
    other_iid, _ = store.save_incident(incident("orders"))
    args = {"incident_id": iid, "service": "payments", "action": "restart"}
    if change == "incident":
        args["incident_id"] = other_iid
    elif change == "service":
        args["service"] = "orders"
    else:
        args["action"] = "delete_database"
    assert store.consume_approval(rid, RECOVERY, **args) == (False, "approval_mismatch")
    assert store.consume_approval(rid, RECOVERY, iid, "payments", "restart") == (True, "consumed")  # still valid


def test_unknown_approval_refused(store):
    assert store.consume_approval(42, RECOVERY, 1, "payments", "restart") == (False, "approval_not_found")


def test_executor_cannot_be_the_approver(store):
    iid, rid = approved(store)
    assert store.consume_approval(rid, ADMIN, iid, "payments", "restart") == (False, "executor_is_approver_or_proposer")


def test_approval_for_resolved_incident_refused(store):
    iid, rid = approved(store)
    store.resolve_incident(iid, "recovered on its own")
    assert store.consume_approval(rid, RECOVERY, iid, "payments", "restart") == (False, "incident_not_open")


def test_concurrent_consumption_yields_exactly_one_success(store):
    iid, rid = approved(store)
    stores = [Store(store.path) for _ in range(8)]  # separate connections, like separate processes
    barrier, results = threading.Barrier(len(stores)), []

    def attempt(s):
        barrier.wait()
        results.append(s.consume_approval(rid, RECOVERY, iid, "payments", "restart"))

    threads = [threading.Thread(target=attempt, args=(s,)) for s in stores]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results) == [(False, "approval_already_used")] * 7 + [(True, "consumed")]


def test_timeline_collects_incident_history(store):
    iid, rid = approved(store)
    store.audit("cid12345", ADMIN, "human", "recovery.approve", "payments", "allow", "ok", iid)
    t = store.timeline(iid)
    assert t["incident"]["id"] == iid and t["recovery_requests"][0]["id"] == rid
    assert t["audit"][0]["action"] == "recovery.approve"
    assert store.timeline(999) is None


# ---- recovery from expiry and agent crashes ----
def test_expired_approval_does_not_block_a_new_proposal(store):
    iid, rid = approved(store, ttl=1)
    time.sleep(1.1)
    new, reason = store.propose_recovery(iid, None, "payments", "restart", "again", INVESTIGATOR, "m")
    assert reason == "pending" and new != rid
    assert store.get_request(rid)["status"] == "expired"
    assert store.consume_approval(rid, RECOVERY, iid, "payments", "restart") == (False, "approval_expired")
    assert [r["id"] for r in store.list_requests("expired")] == [rid]


def test_live_approval_still_blocks_a_second_proposal(store):
    iid, _ = approved(store)
    assert store.propose_recovery(iid, None, "payments", "restart", "r", INVESTIGATOR, "m") == \
        (None, "recovery_request_already_open")


def test_abandoned_investigation_can_be_retried(store):
    iid, _ = store.save_incident(incident())
    inv, _ = store.queue_investigation(iid, "m")
    store.claim_investigation(INVESTIGATOR)
    assert store.queue_investigation(iid, DEV) == (None, "investigation_already_active")
    with store._tx() as c:
        c.execute("UPDATE investigations SET started_at = '2026-01-01T00:00:00.000+00:00' WHERE id = ?", (inv,))
    assert store.queue_investigation(iid, DEV)[1] == "queued"
    old = store.get_investigation(inv)
    assert (old["status"], old["error"]) == ("failed", "abandoned_by_agent")


def test_migrates_v1_requests_to_v2(tmp_path):
    from db.store import SCHEMA_V1, _statements
    path = tmp_path / "v1.db"
    with sqlite3.connect(path) as c:
        for stmt in _statements(SCHEMA_V0 + SCHEMA_V1):
            c.execute(stmt)
        c.execute("INSERT INTO incidents (service, severity, summary, signals, created_at) VALUES ('orders','high','s','[]','t')")
        c.execute("INSERT INTO recovery_requests (incident_id, service, action, rationale, proposed_by, requested_by,"
                  " status, created_at) VALUES (1,'orders','restart','r','a','b','pending','t')")
        c.execute("PRAGMA user_version = 1")
    s = Store(path)
    assert (s.get_request(1)["service"], s.get_request(1)["status"]) == ("orders", "pending")
    assert len(list((tmp_path / "backups").glob("v1-v1-*.db"))) == 1


# ---- resolving an incident closes the work that depended on it ----
def test_resolving_closes_pending_request_and_queued_investigation(store):
    iid, rid = proposed(store)
    inv, _ = store.queue_investigation(iid, DEV)
    assert store.resolve_incident(iid, "signals cleared")
    assert store.list_requests("pending") == [] and store.get_request(rid)["status"] == "expired"
    assert store.consume_approval(rid, RECOVERY, iid, "payments", "restart") == (False, "incident_not_open")
    v = store.get_investigation(inv)
    assert (v["status"], v["error"]) == ("failed", "incident_resolved") and v["finished_at"]


def test_agent_poll_releases_abandoned_investigation(store):
    """The dashboard hides 'Investigate again' while one is running, so polling must release it."""
    iid, _ = store.save_incident(incident())
    inv, _ = store.queue_investigation(iid, DEV)
    store.claim_investigation("agent-1")
    with store._tx() as c:
        c.execute("UPDATE investigations SET started_at = '2020-01-01T00:00:00.000+00:00' WHERE id = ?", (inv,))
    assert store.claim_investigation("agent-1") is None
    assert store.get_investigation(inv)["error"] == "abandoned_by_agent"


def test_simultaneous_first_start_migrates_once(tmp_path):
    for i in range(5):
        path, barrier = tmp_path / f"{i}.db", threading.Barrier(6)

        def start(_, path=path, barrier=barrier):
            barrier.wait()
            return Store(path).list_incidents()
        with ThreadPoolExecutor(6) as ex:
            assert list(ex.map(start, range(6))) == [[]] * 6
