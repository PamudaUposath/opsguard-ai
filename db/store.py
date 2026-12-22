"""SQLite storage for OpsGuard (Python standard library only; no database server).

The one data layer for incidents, investigations, recovery requests (approvals) and the
append-only audit log. Every process opens its own short-lived connection per operation;
state changes that must not race use a single conditional UPDATE or BEGIN IMMEDIATE, so
they stay atomic across threads and processes.

Location: OPSGUARD_DB in .env (default data/opsguard.db, excluded from Git).
Before migrating an existing file to a newer schema, a copy is saved to data/backups/.
"""

import json
import os
import shutil
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_VERSION = 2
ACTIONS = ("restart",)  # the only recovery action that exists; nothing can delete data
DEFAULT_APPROVAL_TTL = 300  # seconds an approval stays usable
STALE_RECOVERY = 60  # seconds after which a restart without a recorded outcome counts as interrupted
STALE_INVESTIGATION = 600  # seconds after which a 'running' investigation counts as abandoned

# v0 = the M1 store (incidents only). v1 adds everything below.
SCHEMA_V0 = """
CREATE TABLE IF NOT EXISTS incidents (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    service     TEXT NOT NULL,
    severity    TEXT NOT NULL CHECK (severity IN ('high', 'critical')),
    summary     TEXT NOT NULL,
    signals     TEXT NOT NULL,  -- JSON list from services.detector
    status      TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved')),
    created_at  TEXT NOT NULL,
    resolved_at TEXT
);
-- At most one open incident per service, so repeated polling does not create duplicates.
CREATE UNIQUE INDEX IF NOT EXISTS one_open_per_service ON incidents(service) WHERE status = 'open';
"""

SCHEMA_V1 = """
ALTER TABLE incidents ADD COLUMN updated_at TEXT;
ALTER TABLE incidents ADD COLUMN resolution TEXT;
UPDATE incidents SET updated_at = created_at WHERE updated_at IS NULL;

CREATE TABLE investigations (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id  INTEGER NOT NULL REFERENCES incidents(id),
    status       TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    requested_by TEXT NOT NULL,
    agent        TEXT,
    report       TEXT,  -- JSON: root_cause, evidence, uncertainty, proposed_action, ...
    tool_calls   TEXT,  -- JSON list of {tool, args}
    error        TEXT,
    created_at   TEXT NOT NULL,
    started_at   TEXT,
    finished_at  TEXT
);
CREATE UNIQUE INDEX one_active_investigation ON investigations(incident_id)
    WHERE status IN ('queued', 'running');

CREATE TABLE recovery_requests (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id      INTEGER NOT NULL REFERENCES incidents(id),
    investigation_id INTEGER REFERENCES investigations(id),
    service          TEXT NOT NULL,
    action           TEXT NOT NULL CHECK (action IN ('restart')),
    rationale        TEXT NOT NULL,
    proposed_by      TEXT NOT NULL,
    requested_by     TEXT NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'consumed')),
    created_at       TEXT NOT NULL,
    decided_by       TEXT,
    decided_at       TEXT,
    decision_note    TEXT,
    expires_at       TEXT,
    executed_by      TEXT,
    executed_at      TEXT,
    outcome_status   TEXT CHECK (outcome_status IN ('succeeded', 'failed')),
    outcome          TEXT  -- JSON
);
CREATE UNIQUE INDEX one_open_request ON recovery_requests(incident_id)
    WHERE status IN ('pending', 'approved');

CREATE TABLE audit_events (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    ts             TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    actor          TEXT NOT NULL,
    actor_type     TEXT NOT NULL,
    action         TEXT NOT NULL,
    target         TEXT NOT NULL,
    incident_id    INTEGER,
    decision       TEXT NOT NULL CHECK (decision IN ('allow', 'deny')),
    reason         TEXT NOT NULL
);
CREATE INDEX audit_by_incident ON audit_events(incident_id);

CREATE TABLE metric_samples (  -- written by the monitor each scan; pruned to a rolling window
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    ts             TEXT NOT NULL,
    service        TEXT NOT NULL,
    status         TEXT NOT NULL,
    error_rate     REAL NOT NULL,
    latency_p95_ms REAL NOT NULL,
    latency_mean_ms REAL NOT NULL,
    cpu_pct        REAL NOT NULL,
    memory_pct     REAL NOT NULL
);
CREATE INDEX samples_by_service ON metric_samples(service, id);
-- Append-only: the database itself refuses edits and deletions of audit rows.
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_events
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_events
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""

# v2: 'expired' becomes a stored status, so an unused, expired approval no longer blocks a new
# proposal through one_open_request. SQLite cannot alter a CHECK, so the table is rebuilt.
_V1_TABLE = SCHEMA_V1[SCHEMA_V1.index("CREATE TABLE recovery_requests"):SCHEMA_V1.index("CREATE UNIQUE INDEX one_open_request")]
SCHEMA_V2 = (
    _V1_TABLE.replace("recovery_requests", "recovery_requests_v2", 1).replace("'consumed')", "'consumed', 'expired')")
    + """
INSERT INTO recovery_requests_v2 SELECT * FROM recovery_requests;
DROP TABLE recovery_requests;
ALTER TABLE recovery_requests_v2 RENAME TO recovery_requests;
CREATE UNIQUE INDEX one_open_request ON recovery_requests(incident_id)
    WHERE status IN ('pending', 'approved');
""")


def db_path() -> Path:
    load_dotenv(ROOT / ".env")
    path = Path(os.getenv("OPSGUARD_DB") or os.getenv("OPSGUARD_DB_PATH") or "data/opsguard.db")
    return path if path.is_absolute() else ROOT / path


def now() -> datetime:
    return datetime.now(timezone.utc)


def iso(t: datetime) -> str:
    return t.isoformat(timespec="milliseconds")


def _loads(row: sqlite3.Row | None, *json_cols: str) -> dict | None:
    if row is None:
        return None
    d = dict(row)
    for c in json_cols:
        if d.get(c) is not None:
            d[c] = json.loads(d[c])
    return d


class Store:
    def __init__(self, path: Path | str | None = None, approval_ttl: int | None = None):
        self.path = Path(path) if path else db_path()
        self.approval_ttl = approval_ttl or int(os.getenv("APPROVAL_TTL_SECONDS", DEFAULT_APPROVAL_TTL))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._migrate()

    # ---- connection and schema ----
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=15, isolation_level=None)  # explicit transactions
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 15000")
        return conn

    @contextmanager
    def _tx(self, immediate: bool = True):
        """One transaction. IMMEDIATE takes the write lock up front, so check-then-write is atomic."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _migrate(self) -> None:
        conn = self._connect()
        try:
            _use_wal(conn)
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version > SCHEMA_VERSION:
                raise RuntimeError(f"database schema v{version} is newer than this code (v{SCHEMA_VERSION})")
            if version == SCHEMA_VERSION:
                return
            has_data = conn.execute("SELECT count(*) FROM sqlite_master WHERE name = 'incidents'").fetchone()[0]
        finally:
            conn.close()
        if has_data:
            self._backup(f"v{version}")
        with self._tx() as c:  # whole migration in one transaction (executescript would commit early)
            version = c.execute("PRAGMA user_version").fetchone()[0]
            if version == SCHEMA_VERSION:  # another process migrated while we waited for the lock
                return
            script = (SCHEMA_V0 + SCHEMA_V1 if version < 1 else "") + SCHEMA_V2
            for stmt in _statements(script):
                c.execute(stmt)
            c.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def _backup(self, label: str) -> Path:
        dest = self.path.parent / "backups" / f"{self.path.stem}-{label}-{now():%Y%m%d-%H%M%S}.db"
        dest.parent.mkdir(parents=True, exist_ok=True)
        src = sqlite3.connect(self.path)
        try:
            with sqlite3.connect(dest) as out:
                src.backup(out)
        finally:
            src.close()
        return dest

    # ---- incidents ----
    def save_incident(self, incident: dict) -> tuple[int, bool]:
        """Open an incident, or refresh the one already open for that service. Returns (id, created)."""
        t = iso(now())
        with self._tx() as c:
            row = c.execute("SELECT id FROM incidents WHERE service = ? AND status = 'open'",
                            (incident["service"],)).fetchone()
            if row:
                c.execute("UPDATE incidents SET severity = ?, summary = ?, signals = ?, updated_at = ? WHERE id = ?",
                          (incident["severity"], incident["summary"], json.dumps(incident["signals"]), t, row["id"]))
                return row["id"], False
            cur = c.execute("INSERT INTO incidents (service, severity, summary, signals, status, created_at, updated_at)"
                            " VALUES (?, ?, ?, ?, 'open', ?, ?)",
                            (incident["service"], incident["severity"], incident["summary"],
                             json.dumps(incident["signals"]), t, t))
            return cur.lastrowid, True

    def resolve_incident(self, incident_id: int, resolution: str) -> bool:
        """Mark an open incident resolved. Returns False if it is not open or does not exist.
        Undecided or unused requests and queued investigations of resolved incidents are closed too:
        nobody can act on them any more, so they must not stay listed as waiting."""
        t = iso(now())
        with self._tx() as c:
            done = c.execute("UPDATE incidents SET status = 'resolved', resolved_at = ?, updated_at = ?, resolution = ?"
                             " WHERE id = ? AND status = 'open'", (t, t, resolution[:300], incident_id)).rowcount == 1
            resolved = "incident_id IN (SELECT id FROM incidents WHERE status = 'resolved')"
            c.execute(f"UPDATE recovery_requests SET status = 'expired' WHERE status IN ('pending', 'approved') AND {resolved}")
            c.execute("UPDATE investigations SET status = 'failed', error = 'incident_resolved', finished_at = ?"
                      f" WHERE status = 'queued' AND {resolved}", (t,))
            return done

    def get_incident(self, incident_id: int) -> dict | None:
        with self._tx(immediate=False) as c:
            return _loads(c.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone(), "signals")

    def open_incident(self, service: str) -> dict | None:
        with self._tx(immediate=False) as c:
            return _loads(c.execute("SELECT * FROM incidents WHERE service = ? AND status = 'open'",
                                    (service,)).fetchone(), "signals")

    def list_incidents(self, status: str | None = None, limit: int = 50) -> list[dict]:
        with self._tx(immediate=False) as c:
            if status:
                rows = c.execute("SELECT * FROM incidents WHERE status = ? ORDER BY id DESC LIMIT ?", (status, limit))
            else:
                rows = c.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,))
            return [_loads(r, "signals") for r in rows.fetchall()]

    # ---- investigations ----
    def queue_investigation(self, incident_id: int, requested_by: str) -> tuple[int | None, str]:
        with self._tx() as c:
            inc = c.execute("SELECT status FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if inc is None:
                return None, "incident_not_found"
            if inc["status"] != "open":
                return None, "incident_not_open"
            self._fail_abandoned(c)
            if c.execute("SELECT 1 FROM investigations WHERE incident_id = ? AND status IN ('queued', 'running')",
                         (incident_id,)).fetchone():
                return None, "investigation_already_active"
            cur = c.execute("INSERT INTO investigations (incident_id, status, requested_by, created_at)"
                            " VALUES (?, 'queued', ?, ?)", (incident_id, requested_by, iso(now())))
            return cur.lastrowid, "queued"

    @staticmethod
    def _fail_abandoned(c: sqlite3.Connection) -> None:
        """An agent that died mid-run must not block its incident for ever."""
        t = now()
        c.execute("UPDATE investigations SET status = 'failed', error = 'abandoned_by_agent', finished_at = ?"
                  " WHERE status = 'running' AND started_at < ?",
                  (iso(t), iso(t - timedelta(seconds=STALE_INVESTIGATION))))

    def claim_investigation(self, agent: str) -> dict | None:
        """Atomically take the oldest queued investigation whose incident is still open."""
        with self._tx() as c:
            self._fail_abandoned(c)
            row = c.execute(
                "UPDATE investigations SET status = 'running', agent = ?, started_at = ? WHERE id = ("
                " SELECT v.id FROM investigations v JOIN incidents i ON i.id = v.incident_id"
                " WHERE v.status = 'queued' AND i.status = 'open' ORDER BY v.id LIMIT 1) AND status = 'queued'"
                " RETURNING *", (agent, iso(now()))).fetchone()
            return _loads(row, "report", "tool_calls")

    def finish_investigation(self, investigation_id: int, agent: str, report: dict | None,
                             tool_calls: list[dict], error: str | None = None) -> tuple[bool, str]:
        """Store the result. Only the agent that claimed the investigation may finish it."""
        with self._tx() as c:
            row = c.execute("SELECT status, agent FROM investigations WHERE id = ?", (investigation_id,)).fetchone()
            if row is None:
                return False, "investigation_not_found"
            if row["status"] != "running":
                return False, f"investigation_not_running:{row['status']}"
            if row["agent"] != agent:
                return False, "investigation_claimed_by_other_agent"
            c.execute("UPDATE investigations SET status = ?, report = ?, tool_calls = ?, error = ?, finished_at = ?"
                      " WHERE id = ?", ("failed" if error else "completed",
                                        json.dumps(report) if report is not None else None,
                                        json.dumps(tool_calls), error[:500] if error else None,
                                        iso(now()), investigation_id))
            return True, "failed" if error else "completed"

    def get_investigation(self, investigation_id: int) -> dict | None:
        with self._tx(immediate=False) as c:
            return _loads(c.execute("SELECT * FROM investigations WHERE id = ?", (investigation_id,)).fetchone(),
                          "report", "tool_calls")

    def list_investigations(self, incident_id: int | None = None, limit: int = 50) -> list[dict]:
        with self._tx(immediate=False) as c:
            if incident_id is not None:
                rows = c.execute("SELECT * FROM investigations WHERE incident_id = ? ORDER BY id DESC LIMIT ?",
                                 (incident_id, limit))
            else:
                rows = c.execute("SELECT * FROM investigations ORDER BY id DESC LIMIT ?", (limit,))
            return [_loads(r, "report", "tool_calls") for r in rows.fetchall()]

    # ---- recovery requests and approvals ----
    def propose_recovery(self, incident_id: int, investigation_id: int | None, service: str, action: str,
                         rationale: str, proposed_by: str, requested_by: str) -> tuple[int | None, str]:
        with self._tx() as c:
            inc = c.execute("SELECT service, status FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if inc is None:
                return None, "incident_not_found"
            if inc["status"] != "open":
                return None, "incident_not_open"
            if service != inc["service"]:
                return None, "service_does_not_match_incident"
            if action not in ACTIONS:
                return None, "action_not_allowed"
            c.execute("UPDATE recovery_requests SET status = 'expired' WHERE incident_id = ? AND status = 'approved'"
                      " AND expires_at <= ?", (incident_id, iso(now())))
            if c.execute("SELECT 1 FROM recovery_requests WHERE incident_id = ? AND status IN ('pending', 'approved')",
                         (incident_id,)).fetchone():
                return None, "recovery_request_already_open"
            cur = c.execute("INSERT INTO recovery_requests (incident_id, investigation_id, service, action, rationale,"
                            " proposed_by, requested_by, status, created_at) VALUES (?,?,?,?,?,?,?, 'pending', ?)",
                            (incident_id, investigation_id, service, action, rationale[:1000], proposed_by,
                             requested_by, iso(now())))
            return cur.lastrowid, "pending"

    def decide(self, request_id: int, approver: str, approve: bool, incident_id: int, service: str, action: str,
               note: str = "", forbidden_approvers: frozenset[str] = frozenset()) -> tuple[bool, str]:
        """Approve or reject a pending request. The caller states what it believes it is deciding
        (incident, service, action); any difference from the stored request is refused."""
        with self._tx() as c:
            r = c.execute("SELECT * FROM recovery_requests WHERE id = ?", (request_id,)).fetchone()
            if r is None:
                return False, "request_not_found"
            if (r["incident_id"], r["service"], r["action"]) != (incident_id, service, action):
                return False, "request_mismatch"
            if r["status"] != "pending":
                return False, f"request_not_pending:{r['status']}"
            if approver in {r["proposed_by"], r["requested_by"]} or approver in forbidden_approvers:
                return False, "self_approval"
            inc = c.execute("SELECT status FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if inc["status"] != "open":
                return False, "incident_not_open"
            t = now()
            c.execute("UPDATE recovery_requests SET status = ?, decided_by = ?, decided_at = ?, decision_note = ?,"
                      " expires_at = ? WHERE id = ? AND status = 'pending'",
                      ("approved" if approve else "rejected", approver, iso(t), note[:300],
                       iso(t + timedelta(seconds=self.approval_ttl)) if approve else None, request_id))
            return True, "approved" if approve else "rejected"

    def consume_approval(self, request_id: int, executor: str, incident_id: int, service: str,
                         action: str) -> tuple[bool, str]:
        """Use an approval exactly once. The UPDATE is the atomic gate: two simultaneous callers
        cannot both match status = 'approved'. The reason for a refusal is looked up afterwards."""
        t = iso(now())
        with self._tx() as c:
            won = c.execute(
                "UPDATE recovery_requests SET status = 'consumed', executed_by = ?, executed_at = ?"
                " WHERE id = ? AND status = 'approved' AND expires_at > ? AND incident_id = ? AND service = ?"
                " AND action = ? AND decided_by <> ? AND proposed_by <> ? AND requested_by <> ?"
                " AND EXISTS (SELECT 1 FROM incidents WHERE id = ? AND status = 'open') RETURNING id",
                (executor, t, request_id, t, incident_id, service, action, executor, executor, executor,
                 incident_id)).fetchone()
            if won:
                return True, "consumed"
            r = c.execute("SELECT * FROM recovery_requests WHERE id = ?", (request_id,)).fetchone()
        if r is None:
            return False, "approval_not_found"
        if (r["incident_id"], r["service"], r["action"]) != (incident_id, service, action):
            return False, "approval_mismatch"
        if r["status"] == "consumed":
            return False, "approval_already_used"
        if r["status"] == "rejected":
            return False, "approval_rejected"
        if r["status"] == "pending":
            return False, "approval_not_granted"
        if r["status"] == "expired" and (r["expires_at"] is None or r["expires_at"] > t):
            return False, "incident_not_open"  # closed early by resolve_incident
        if r["status"] == "expired" or r["expires_at"] <= t:
            return False, "approval_expired"
        if executor in {r["decided_by"], r["proposed_by"], r["requested_by"]}:
            return False, "executor_is_approver_or_proposer"
        return False, "incident_not_open"

    def recovery_in_progress(self, incident_id: int) -> bool:
        """True while a restart has used its approval but its verified outcome is not recorded yet."""
        with self._tx(immediate=False) as c:
            return c.execute("SELECT 1 FROM recovery_requests WHERE incident_id = ? AND status = 'consumed'"
                             " AND outcome_status IS NULL AND executed_at > ?",
                             (incident_id, iso(now() - timedelta(seconds=STALE_RECOVERY)))).fetchone() is not None

    def record_outcome(self, request_id: int, executor: str, succeeded: bool, outcome: dict) -> bool:
        with self._tx() as c:
            return c.execute("UPDATE recovery_requests SET outcome_status = ?, outcome = ? WHERE id = ?"
                             " AND status = 'consumed' AND executed_by = ? AND outcome_status IS NULL",
                             ("succeeded" if succeeded else "failed", json.dumps(outcome), request_id,
                              executor)).rowcount == 1

    def get_request(self, request_id: int) -> dict | None:
        with self._tx(immediate=False) as c:
            return self._request_view(c.execute("SELECT * FROM recovery_requests WHERE id = ?",
                                                (request_id,)).fetchone())

    def list_requests(self, status: str | None = None, incident_id: int | None = None,
                      limit: int = 50) -> list[dict]:
        """status may be pending, approved (usable now), expired, rejected or consumed."""
        t = iso(now())
        where, params = [], []
        if status == "approved":
            where.append("status = 'approved' AND expires_at > ?"); params.append(t)
        elif status == "expired":
            where.append("(status = 'expired' OR (status = 'approved' AND expires_at <= ?))"); params.append(t)
        elif status:
            where.append("status = ?"); params.append(status)
        if incident_id is not None:
            where.append("incident_id = ?"); params.append(incident_id)
        sql = "SELECT * FROM recovery_requests" + (" WHERE " + " AND ".join(where) if where else "")
        with self._tx(immediate=False) as c:
            rows = c.execute(sql + " ORDER BY id DESC LIMIT ?", (*params, limit)).fetchall()
            return [self._request_view(r) for r in rows]

    @staticmethod
    def _request_view(row: sqlite3.Row | None) -> dict | None:
        d = _loads(row, "outcome")
        if d and d["status"] == "approved" and d["expires_at"] <= iso(now()):
            d["status"] = "expired"  # shown as expired; consume_approval refuses it
        return d

    # ---- audit (append-only) ----
    def audit(self, correlation_id: str, actor: str, actor_type: str, action: str, target: str,
              decision: str, reason: str, incident_id: int | None = None) -> None:
        with self._tx() as c:
            c.execute("INSERT INTO audit_events (ts, correlation_id, actor, actor_type, action, target, incident_id,"
                      " decision, reason) VALUES (?,?,?,?,?,?,?,?,?)",
                      (iso(now()), correlation_id, actor, actor_type, action, target[:200], incident_id,
                       decision, reason[:300]))

    def list_audit(self, limit: int = 50, decision: str | None = None, incident_id: int | None = None,
                   after_id: int = 0) -> list[dict]:
        where, params = ["id > ?"], [after_id]
        if decision:
            where.append("decision = ?"); params.append(decision)
        if incident_id is not None:
            where.append("incident_id = ?"); params.append(incident_id)
        with self._tx(immediate=False) as c:
            return [dict(r) for r in c.execute(f"SELECT * FROM audit_events WHERE {' AND '.join(where)}"
                                               " ORDER BY id DESC LIMIT ?", (*params, limit)).fetchall()]

    # ---- metric history (synthetic service metrics, for charts) ----
    def add_sample(self, service: str, health: dict, metrics: dict, keep_seconds: int = 3600) -> None:
        t = now()
        with self._tx() as c:
            c.execute("INSERT INTO metric_samples (ts, service, status, error_rate, latency_p95_ms, latency_mean_ms,"
                      " cpu_pct, memory_pct) VALUES (?,?,?,?,?,?,?,?)",
                      (iso(t), service, str(health.get("status", "unknown")), float(metrics.get("error_rate", 0)),
                       float(metrics.get("latency_p95_ms", 0)), float(metrics.get("latency_mean_ms", 0)),
                       float(metrics.get("cpu_pct", 0)), float(metrics.get("memory_pct", 0))))
            c.execute("DELETE FROM metric_samples WHERE ts < ?", (iso(t - timedelta(seconds=keep_seconds)),))

    def list_samples(self, service: str, limit: int = 120) -> list[dict]:
        with self._tx(immediate=False) as c:
            rows = c.execute("SELECT * FROM metric_samples WHERE service = ? ORDER BY id DESC LIMIT ?",
                             (service, limit)).fetchall()
            return [dict(r) for r in reversed(rows)]

    def timeline(self, incident_id: int) -> dict | None:
        inc = self.get_incident(incident_id)
        if inc is None:
            return None
        return {"incident": inc, "investigations": self.list_investigations(incident_id),
                "recovery_requests": self.list_requests(incident_id=incident_id),
                "audit": self.list_audit(200, incident_id=incident_id)}


def _use_wal(conn: sqlite3.Connection) -> None:
    """Switch to WAL. SQLite can refuse this at once, ignoring busy_timeout, while another process
    opens the same new file, so retry briefly."""
    for attempt in range(50):
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            return
        except sqlite3.OperationalError as e:
            if "locked" not in str(e) or attempt == 49:
                raise
            time.sleep(0.1)


def _statements(script: str) -> list[str]:
    """Split a schema script into statements, keeping trigger bodies (BEGIN ... END;) intact."""
    out, buf = [], []
    for line in script.splitlines():
        if not line.strip() or line.strip().startswith("--"):
            continue
        buf.append(line)
        text = "\n".join(buf)
        if sqlite3.complete_statement(text):
            out.append(text.strip())
            buf = []
    return out
