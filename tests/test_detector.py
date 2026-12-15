"""Detector tests: pure logic plus real service apps over in-process ASGI (no network)."""

import httpx
import pytest

from services.app import create_app
from services.detector import build_incident, check_service, evaluate

TOKEN = "test-control-token-0123456789"
H = {"X-Control-Token": TOKEN}


def test_evaluate_healthy_has_no_signals():
    assert evaluate({"status": "healthy"}, {"window_requests": 10, "error_rate": 0.0, "latency_p95_ms": 20,
                                            "cpu_pct": 12, "memory_pct": 35}) == []
    assert build_incident("orders", []) is None


def test_error_rate_needs_minimum_requests():
    m = {"window_requests": 2, "error_rate": 1.0}
    assert evaluate({"status": "healthy"}, m) == []
    m["window_requests"] = 5
    assert [s["signal"] for s in evaluate({"status": "healthy"}, m)] == ["high_error_rate"]


def test_pressure_is_high_not_critical():
    inc = build_incident("payments", evaluate({"status": "degraded"}, {"cpu_pct": 95, "memory_pct": 91}))
    assert inc["severity"] == "high"


@pytest.fixture
def clients():
    def make(name):
        app = create_app(name, TOKEN, slow_seconds=0.05)
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")
    return {n: make(n) for n in ("orders", "payments")}


async def test_detects_injected_http500_only_on_target(clients):
    for c in clients.values():
        for _ in range(6):
            await c.get("/work")
    assert await check_service(clients["payments"], "payments") is None
    await clients["payments"].post("/control/fail", json={"mode": "http500"}, headers=H)
    for _ in range(6):
        await clients["payments"].get("/work")
    inc = await check_service(clients["payments"], "payments")
    assert inc["severity"] == "critical"
    assert {"health_unhealthy", "high_error_rate"} <= {s["signal"] for s in inc["signals"]}
    assert await check_service(clients["orders"], "orders") is None
    await clients["payments"].post("/control/restart", headers=H)
    assert await check_service(clients["payments"], "payments") is None


async def test_unreachable_service_is_critical():
    c = httpx.AsyncClient(base_url="http://127.0.0.1:1", timeout=1)
    inc = await check_service(c, "orders")
    assert inc["severity"] == "critical" and inc["signals"][0]["signal"] == "service_unreachable"
    await c.aclose()
