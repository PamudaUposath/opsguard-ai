"""Tests for the simulated microservices (no ThunderID, no Ollama)."""

import asyncio

import httpx
import pytest
from fastapi.testclient import TestClient

from services.app import create_app

TOKEN = "test-control-token-0123456789"
H = {"X-Control-Token": TOKEN}


@pytest.fixture
def client():
    return TestClient(create_app("payments", TOKEN, slow_seconds=0.05))


def test_healthy_by_default(client):
    assert client.get("/health").json()["status"] == "healthy"
    assert client.get("/work").status_code == 200
    m = client.get("/metrics").json()
    assert m["error_rate"] == 0.0 and m["synthetic"] is True


def test_http500_injection_and_recovery(client):
    assert client.post("/control/fail", json={"mode": "http500"}, headers=H).status_code == 200
    assert all(client.get("/work").status_code == 500 for _ in range(5))
    assert client.get("/health").status_code == 503
    assert client.get("/health").json()["status"] == "unhealthy"
    m = client.get("/metrics").json()
    assert m["error_rate"] == 1.0 and m["errors_total"] == 5
    logs = client.get("/logs?limit=5").json()["logs"]
    assert any("HTTP 500" in e["message"] and e["level"] == "ERROR" for e in logs)

    r = client.post("/control/restart", headers=H).json()
    assert r["restarted"] is True and r["restarts"] == 1
    assert client.get("/health").json()["status"] == "healthy"
    assert client.get("/work").status_code == 200
    assert client.get("/metrics").json()["error_rate"] == 0.0


def test_latency_and_pressure_modes(client):
    client.post("/control/fail", json={"mode": "latency"}, headers=H)
    client.get("/work")
    m = client.get("/metrics").json()
    assert m["latency_p95_ms"] >= 40
    assert client.get("/health").json()["status"] == "degraded"
    client.post("/control/fail", json={"mode": "pressure"}, headers=H)
    m = client.get("/metrics").json()
    assert m["cpu_pct"] > 90 and m["memory_pct"] > 85


@pytest.mark.parametrize("path,body", [("/control/fail", {"mode": "http500"}), ("/control/reset", None),
                                       ("/control/restart", None), ("/control/log", {"message": "x"})])
def test_control_requires_token(client, path, body):
    assert client.post(path, json=body).status_code == 401
    assert client.post(path, json=body, headers={"X-Control-Token": "wrong"}).status_code == 401


def test_invalid_mode_and_log_limits(client):
    assert client.post("/control/fail", json={"mode": "rm -rf"}, headers=H).status_code == 422
    assert client.post("/control/log", json={"message": "a" * 501}, headers=H).status_code == 422
    assert client.get("/logs?limit=1000").status_code == 422


def test_injected_log_is_labelled(client):
    client.post("/control/log", json={"level": "ERROR", "message": "synthetic test line"}, headers=H)
    last = client.get("/logs?limit=1").json()["logs"][-1]
    assert last["injected"] is True and last["synthetic"] is True


def test_short_control_token_rejected():
    with pytest.raises(ValueError):
        create_app("orders", "short")
    with pytest.raises(ValueError):
        create_app("billing", TOKEN)


async def test_request_in_flight_during_restart_does_not_pollute_new_metrics():
    """A slow request that began before the restart must not count against the restarted service."""
    transport = httpx.ASGITransport(app=create_app("payments", TOKEN, slow_seconds=0.3))
    async with httpx.AsyncClient(transport=transport, base_url="http://svc") as c:
        await c.post("/control/fail", json={"mode": "latency"}, headers=H)
        slow = asyncio.create_task(c.get("/work"))
        await asyncio.sleep(0.1)
        await c.post("/control/restart", headers=H)
        assert (await slow).status_code == 200
        m = (await c.get("/metrics")).json()
        assert (m["window_requests"], m["latency_p95_ms"]) == (0, 0.0)
        assert m["requests_total"] == 1
