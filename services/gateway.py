"""Server-side access to the simulated services. The control token lives only here.

Used by the MCP server (read tools, approved restart), the monitor and the API demo panel.
Nothing here can reach a host shell, Docker or a real process: restart is the simulated
`/control/restart` endpoint of an allow-listed demo service.
"""

import asyncio

import httpx

from services.app import SERVICES
from services.detector import check_service

MAX_LOG_LINES = 50
MAX_LOG_CHARS = 300


class UnknownService(ValueError):
    pass


class ServiceGateway:
    def __init__(self, clients: dict[str, httpx.AsyncClient], control_token: str):
        if len(control_token) < 16:
            raise ValueError("control token must be at least 16 characters")
        self._clients = clients
        self._ctl = {"X-Control-Token": control_token}

    @classmethod
    def local(cls, ports: dict[str, int], control_token: str, timeout: float = 5) -> "ServiceGateway":
        return cls({n: httpx.AsyncClient(base_url=f"http://127.0.0.1:{p}", timeout=timeout)
                    for n, p in ports.items()}, control_token)

    @property
    def names(self) -> list[str]:
        return [n for n in SERVICES if n in self._clients]

    def _c(self, service: str) -> httpx.AsyncClient:
        if service not in SERVICES or service not in self._clients:
            raise UnknownService(service)
        return self._clients[service]

    async def health(self, service: str) -> dict:
        return (await self._c(service).get("/health")).json()  # 503 is a valid 'unhealthy' answer

    async def metrics(self, service: str) -> dict:
        return (await self._c(service).get("/metrics")).json()

    async def logs(self, service: str, limit: int = 20) -> dict:
        limit = max(1, min(int(limit), MAX_LOG_LINES))
        data = (await self._c(service).get("/logs", params={"limit": limit})).json()
        for line in data.get("logs", []):
            line["message"] = str(line.get("message", ""))[:MAX_LOG_CHARS]
        return data

    async def detect(self, service: str) -> dict | None:
        return await check_service(self._c(service), service)

    async def restart(self, service: str) -> dict:
        r = await self._c(service).post("/control/restart", headers=self._ctl)
        r.raise_for_status()
        return r.json()

    async def verify(self, service: str, probes: int = 3) -> dict:
        """Post-recovery check: health endpoint healthy and every probe request succeeds."""
        health = await self.health(service)
        codes = [(await self._c(service).get("/work")).status_code for _ in range(probes)]
        ok = health.get("status") == "healthy" and all(c == 200 for c in codes)
        return {"healthy": ok, "health_status": health.get("status"), "probe_status_codes": codes,
                "restarts": health.get("restarts")}

    # ---- demo controls (API: demo-control scope only) ----
    async def inject(self, service: str, mode: str) -> dict:
        r = await self._c(service).post("/control/fail", json={"mode": mode}, headers=self._ctl)
        r.raise_for_status()
        return r.json()

    async def reset(self, service: str) -> dict:
        r = await self._c(service).post("/control/reset", headers=self._ctl)
        r.raise_for_status()
        return r.json()

    async def add_log(self, service: str, level: str, message: str) -> dict:
        r = await self._c(service).post("/control/log", json={"level": level, "message": message},
                                        headers=self._ctl)
        r.raise_for_status()
        return r.json()

    async def traffic(self, service: str, requests: int = 10) -> list[int]:
        """Generate synthetic traffic so error-rate and latency windows fill up."""
        return [r.status_code for r in await asyncio.gather(
            *(self._c(service).get("/work") for _ in range(max(1, min(requests, 50)))))]

    async def aclose(self) -> None:
        for c in self._clients.values():
            await c.aclose()
