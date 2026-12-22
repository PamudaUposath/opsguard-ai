"""Simulated microservice (SYNTHETIC data only; no real infrastructure is touched).

One app factory serves orders, payments and inventory. Failures are injected through
token-protected control endpoints and only change in-memory simulated state.
Modes: healthy | http500 | latency | pressure.
"""

import asyncio
import hmac
import statistics
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

SERVICES = ("orders", "payments", "inventory")
Mode = Literal["healthy", "http500", "latency", "pressure"]
WINDOW = 50  # recent requests used for error rate / latency


class FailRequest(BaseModel):
    mode: Mode


class LogRequest(BaseModel):
    level: Literal["INFO", "WARNING", "ERROR"] = "INFO"
    message: str = Field(min_length=1, max_length=500)


class SimState:
    def __init__(self, name: str, slow_seconds: float):
        self.name = name
        self.slow_seconds = slow_seconds
        self.started = time.time()
        self.logs: deque[dict] = deque(maxlen=200)
        self.recent: deque[tuple[float, bool]] = deque(maxlen=WINDOW)  # (latency_ms, is_error)
        self.requests = 0
        self.errors = 0
        self.restarts = 0
        self.mode: Mode = "healthy"
        self.generation = 0  # goes up when the metric window is cleared

    def log(self, level: str, message: str, **extra) -> None:
        self.logs.append({"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                          "level": level, "service": self.name, "message": message,
                          "synthetic": True, **extra})

    def resources(self) -> tuple[float, float]:
        return (95.0, 91.0) if self.mode == "pressure" else (12.0, 35.0)  # cpu %, mem %

    def clear_window(self) -> None:
        self.recent.clear()
        self.generation += 1

    def reset(self, reason: str) -> None:
        self.mode = "healthy"
        self.clear_window()
        self.log("INFO", f"service state reset ({reason})")


def create_app(name: str, control_token: str, slow_seconds: float = 1.5) -> FastAPI:
    if name not in SERVICES:
        raise ValueError(f"unknown service {name!r}")
    if len(control_token) < 16:
        raise ValueError("control token must be at least 16 characters")
    st = SimState(name, slow_seconds)
    app = FastAPI(title=f"OpsGuard simulated {name} service", docs_url=None, redoc_url=None)
    st.log("INFO", "service started (synthetic)")

    def require_control(x_control_token: str = Header(default="")) -> None:
        if not hmac.compare_digest(x_control_token.encode(), control_token.encode()):
            raise HTTPException(status_code=401, detail="control token required")

    @app.get("/work")
    async def work():
        """Simulated business request."""
        rid = uuid.uuid4().hex[:8]
        start, generation = time.perf_counter(), st.generation
        status, body = 200, {"service": name, "ok": True, "synthetic": True}
        if st.mode == "latency":
            await asyncio.sleep(st.slow_seconds)
            st.log("WARNING", f"slow response, upstream timeout risk (request {rid})", request_id=rid)
        elif st.mode == "pressure":
            await asyncio.sleep(st.slow_seconds / 3)
            st.log("WARNING", f"memory pressure high, GC pauses (request {rid})", request_id=rid)
        elif st.mode == "http500":
            status, body = 500, {"service": name, "ok": False, "error": "internal error", "synthetic": True}
            st.log("ERROR", f"HTTP 500 database connection pool exhausted (request {rid})", request_id=rid)
        ms = (time.perf_counter() - start) * 1000
        st.requests += 1
        st.errors += status >= 500
        if generation == st.generation:  # a request from before a restart says nothing about the new state
            st.recent.append((ms, status >= 500))
        return JSONResponse(body, status_code=status)

    @app.get("/health")
    async def health():
        unhealthy = st.mode == "http500"
        degraded = st.mode in ("latency", "pressure")
        status = "unhealthy" if unhealthy else "degraded" if degraded else "healthy"
        return JSONResponse({"service": name, "status": status, "restarts": st.restarts,
                             "uptime_s": round(time.time() - st.started, 1), "synthetic": True},
                            status_code=503 if unhealthy else 200)

    @app.get("/metrics")
    async def metrics():
        lat = sorted(m for m, _ in st.recent)
        errs = sum(e for _, e in st.recent)
        p95 = lat[min(len(lat) - 1, int(len(lat) * 0.95))] if lat else 0.0
        cpu, mem = st.resources()
        return {"service": name, "requests_total": st.requests, "errors_total": st.errors,
                "window_requests": len(st.recent),
                "error_rate": round(errs / len(st.recent), 3) if st.recent else 0.0,
                "latency_p95_ms": round(p95, 1),
                "latency_mean_ms": round(statistics.fmean(lat), 1) if lat else 0.0,
                "cpu_pct": cpu, "memory_pct": mem, "restarts": st.restarts, "synthetic": True}

    @app.get("/logs")
    async def logs(limit: int = Query(default=20, ge=1, le=100)):
        return {"service": name, "logs": list(st.logs)[-limit:], "synthetic": True}

    @app.post("/control/fail", dependencies=[Depends(require_control)])
    async def control_fail(req: FailRequest):
        st.mode = req.mode
        st.clear_window()
        st.log("INFO", f"failure injection: mode={req.mode} (synthetic test control)")
        return {"service": name, "mode": req.mode}

    @app.post("/control/log", dependencies=[Depends(require_control)])
    async def control_log(req: LogRequest):
        """Add a synthetic log line (used later for the labelled prompt-injection test)."""
        st.log(req.level, req.message, injected=True)
        return {"service": name, "logged": True}

    @app.post("/control/reset", dependencies=[Depends(require_control)])
    async def control_reset():
        st.reset("manual reset")
        return {"service": name, "mode": st.mode}

    @app.post("/control/restart", dependencies=[Depends(require_control)])
    async def control_restart():
        """Simulated restart: clears failure state and counts the restart. No process is touched."""
        st.restarts += 1
        st.reset("simulated restart")
        return {"service": name, "restarted": True, "restarts": st.restarts}

    return app
