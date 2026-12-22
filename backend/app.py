"""OpsGuard backend API (M2): ThunderID-authenticated, scope-authorised, audited."""

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastmcp.server.auth import TokenVerifier

from backend.auth import (AUDIT_READ, INCIDENTS_READ, LOGS_READ, METRICS_READ, SERVICES_READ, Principal, guard)
from backend.db import Database
from services.app import SERVICES
from services.detector import check_service


def create_app(verifier: TokenVerifier, db: Database, service_clients: dict[str, httpx.AsyncClient]) -> FastAPI:
    app = FastAPI(title="OpsGuard API", docs_url=None, redoc_url=None)
    app.state.verifier, app.state.db, app.state.clients = verifier, db, service_clients

    @app.middleware("http")
    async def correlation_header(request: Request, call_next):
        response = await call_next(request)
        cid = getattr(request.state, "correlation_id", None)
        if cid:
            response.headers["X-Correlation-ID"] = cid
        return response

    def client_for(name: str) -> httpx.AsyncClient:
        if name not in SERVICES or name not in service_clients:
            raise HTTPException(status_code=404, detail="unknown service")
        return service_clients[name]

    async def fetch(name: str, path: str, params: dict | None = None) -> dict:
        try:
            r = await client_for(name).get(path, params=params)
            return r.json()
        except (httpx.HTTPError, ValueError):
            raise HTTPException(status_code=502, detail="service unreachable")

    @app.get("/api/health")
    async def health():
        return {"status": "ok"}

    @app.get("/api/me")
    async def me(p: Principal = Depends(guard(None, "whoami"))):
        return {"subject": p.subject, "client_id": p.client_id, "actor_type": p.actor_type,
                "scopes": sorted(p.scopes)}

    @app.get("/api/services")
    async def services(p: Principal = Depends(guard(SERVICES_READ, "services.list"))):
        return {"services": [await fetch(n, "/health") for n in SERVICES if n in service_clients]}

    @app.get("/api/services/{name}/metrics")
    async def service_metrics(name: str, p: Principal = Depends(guard(METRICS_READ, "metrics.read"))):
        return await fetch(name, "/metrics")

    @app.get("/api/services/{name}/logs")
    async def service_logs(name: str, limit: int = Query(default=20, ge=1, le=100),
                           p: Principal = Depends(guard(LOGS_READ, "logs.read"))):
        return await fetch(name, "/logs", {"limit": limit})

    @app.get("/api/incidents")
    async def incidents(status: str | None = Query(default=None, pattern="^(open|resolved)$"),
                        p: Principal = Depends(guard(INCIDENTS_READ, "incidents.list"))):
        return {"incidents": db.list_incidents(status)}

    @app.post("/api/incidents/scan")
    async def scan(p: Principal = Depends(guard(SERVICES_READ, "incidents.scan"))):
        """Run the deterministic detector; open, update or resolve incidents. Audited."""
        opened, resolved = [], []
        for name, client in service_clients.items():
            found = await check_service(client, name)
            current = db.open_incident(name)
            if found and not current:
                iid = db.create_incident(name, found["severity"], found["summary"], found["signals"])
                opened.append(iid)
                db.audit(p.correlation_id, p.subject, p.actor_type, "incident.opened", name, "allow",
                         found["summary"], iid)
            elif found and current:
                db.update_incident(current["id"], found["severity"], found["summary"], found["signals"])
            elif current:
                db.resolve_incident(current["id"])
                resolved.append(current["id"])
                db.audit(p.correlation_id, p.subject, p.actor_type, "incident.resolved", name, "allow",
                         "detector no longer reports signals", current["id"])
        return {"opened": opened, "resolved": resolved}

    @app.get("/api/audit")
    async def audit(limit: int = Query(default=50, ge=1, le=200),
                    decision: str | None = Query(default=None, pattern="^(allow|deny)$"),
                    p: Principal = Depends(guard(AUDIT_READ, "audit.read"))):
        return {"events": db.list_audit(limit, decision)}

    return app
