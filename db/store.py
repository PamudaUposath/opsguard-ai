"""SQLite storage for incidents (Python standard library only; no database server).

The file is created automatically on first use. Location: OPSGUARD_DB_PATH in .env,
default data/opsguard.db (excluded from Git).
"""

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent

SCHEMA = """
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


def db_path() -> Path:
    load_dotenv(ROOT / ".env")
    path = Path(os.getenv("OPSGUARD_DB_PATH") or "data/opsguard.db")
    return path if path.is_absolute() else ROOT / path


@contextmanager
def connect(path: Path | None = None):
    """Open the database, commit on success, roll back on error, always close."""
    path = path or db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        conn.row_factory = sqlite3.Row
        conn.executescript(SCHEMA)
        with conn:
            yield conn
    finally:
        conn.close()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _to_dict(row: sqlite3.Row) -> dict:
    return {**dict(row), "signals": json.loads(row["signals"])}


def save_incident(incident: dict, path: Path | None = None) -> int:
    """Save a detector incident. Returns its id, or the id of the one already open."""
    with connect(path) as conn:
        conn.execute(
            "INSERT INTO incidents (service, severity, summary, signals, created_at) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT (service) WHERE status = 'open' DO NOTHING",
            (incident["service"], incident["severity"], incident["summary"],
             json.dumps(incident["signals"]), _now()))
        return conn.execute("SELECT id FROM incidents WHERE service = ? AND status = 'open'",
                            (incident["service"],)).fetchone()["id"]


def list_incidents(limit: int = 50, path: Path | None = None) -> list[dict]:
    with connect(path) as conn:
        rows = conn.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [_to_dict(r) for r in rows]


def resolve_incident(incident_id: int, path: Path | None = None) -> bool:
    """Mark an open incident resolved. Returns False if it is not open or does not exist."""
    with connect(path) as conn:
        return conn.execute("UPDATE incidents SET status = 'resolved', resolved_at = ? "
                            "WHERE id = ? AND status = 'open'", (_now(), incident_id)).rowcount == 1
