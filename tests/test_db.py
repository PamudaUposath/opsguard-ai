"""SQLite store tests (temporary file; no server needed)."""

import sqlite3

import pytest

from db.store import connect, list_incidents, resolve_incident, save_incident
from services.detector import build_incident


def incident(service="payments"):
    return build_incident(service, [{"signal": "high_error_rate", "value": 1.0, "threshold": 0.5}])


@pytest.fixture
def path(tmp_path):
    return tmp_path / "new-folder" / "test.db"


def test_saved_incident_survives_reconnect(path):
    new_id = save_incident(incident(), path)
    row = list_incidents(path=path)[0]
    assert row["id"] == new_id and row["severity"] == "critical" and row["status"] == "open"
    assert row["signals"] == incident()["signals"]


def test_one_open_incident_per_service(path):
    first = save_incident(incident(), path)
    assert save_incident(incident(), path) == first
    assert save_incident(incident("orders"), path) != first
    assert resolve_incident(first, path) and not resolve_incident(first, path)
    assert save_incident(incident(), path) != first
    assert len(list_incidents(path=path)) == 3


def test_error_rolls_back(path):
    save_incident(incident(), path)
    with pytest.raises(sqlite3.IntegrityError):
        with connect(path) as conn:
            conn.execute("DELETE FROM incidents")
            conn.execute("INSERT INTO incidents (service) VALUES ('orders')")
    assert len(list_incidents(path=path)) == 1
