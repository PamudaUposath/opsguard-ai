"""SQLite persistence for incidents and the audit log (stdlib only)."""

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  service TEXT NOT NULL,
  severity TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('open','resolved')),
  summary TEXT NOT NULL,
  signals TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  resolved_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_incidents_service_status ON incidents(service, status);
CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  correlation_id TEXT NOT NULL,
  actor TEXT NOT NULL,
  actor_type TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  incident_id INTEGER,
  decision TEXT NOT NULL CHECK (decision IN ('allow','deny')),
  reason TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(id);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Database:
    def __init__(self, path: str = ":memory:"):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(SCHEMA)

    def _run(self, sql: str, params: tuple = ()) -> list[dict]:
        with self._lock:
            cur = self._conn.execute(sql, params)
            rows = [dict(r) for r in cur.fetchall()]
            self._conn.commit()
            self._last_id = cur.lastrowid
            return rows

    # ---- audit ----
    def audit(self, correlation_id: str, actor: str, actor_type: str, action: str, target: str,
              decision: str, reason: str, incident_id: int | None = None) -> None:
        self._run("INSERT INTO audit_events (ts, correlation_id, actor, actor_type, action, target,"
                  " incident_id, decision, reason) VALUES (?,?,?,?,?,?,?,?,?)",
                  (now(), correlation_id, actor, actor_type, action, target, incident_id, decision, reason[:300]))

    def list_audit(self, limit: int = 50, decision: str | None = None) -> list[dict]:
        if decision:
            return self._run("SELECT * FROM audit_events WHERE decision=? ORDER BY id DESC LIMIT ?",
                             (decision, limit))
        return self._run("SELECT * FROM audit_events ORDER BY id DESC LIMIT ?", (limit,))

    # ---- incidents ----
    def _incident(self, row: dict) -> dict:
        row["signals"] = json.loads(row["signals"])
        return row

    def open_incident(self, service: str) -> dict | None:
        rows = self._run("SELECT * FROM incidents WHERE service=? AND status='open' ORDER BY id DESC LIMIT 1",
                         (service,))
        return self._incident(rows[0]) if rows else None

    def create_incident(self, service: str, severity: str, summary: str, signals: list[dict]) -> int:
        t = now()
        self._run("INSERT INTO incidents (service, severity, status, summary, signals, created_at, updated_at)"
                  " VALUES (?,?,'open',?,?,?,?)", (service, severity, summary, json.dumps(signals), t, t))
        return self._last_id

    def update_incident(self, incident_id: int, severity: str, summary: str, signals: list[dict]) -> None:
        self._run("UPDATE incidents SET severity=?, summary=?, signals=?, updated_at=? WHERE id=?",
                  (severity, summary, json.dumps(signals), now(), incident_id))

    def resolve_incident(self, incident_id: int) -> None:
        t = now()
        self._run("UPDATE incidents SET status='resolved', updated_at=?, resolved_at=? WHERE id=?",
                  (t, t, incident_id))

    def list_incidents(self, status: str | None = None, limit: int = 50) -> list[dict]:
        if status:
            rows = self._run("SELECT * FROM incidents WHERE status=? ORDER BY id DESC LIMIT ?", (status, limit))
        else:
            rows = self._run("SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,))
        return [self._incident(r) for r in rows]
