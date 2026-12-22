"""Run the OpsGuard API + dashboard + monitor on http://127.0.0.1:8001 (normally via scripts/start).

Needs ThunderID, .env and the simulated services (services.run_all).
Run alone: uv run python -m backend.run
"""

import asyncio
import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path

import httpx2
import uvicorn
from dotenv import load_dotenv
from fastmcp.server.auth.providers.jwt import JWTVerifier

from backend.app import create_app
from backend.auth import API_SCOPES
from backend.session import OidcSettings
from db.store import ROOT, Store
from security.identity import Allowlist
from services.gateway import ServiceGateway
from services.monitor import run_forever
from services.run_all import PORTS

API_PORT = 8001


def build():
    load_dotenv()
    base = os.environ["THUNDERID_BASE_URL"].rstrip("/")
    ca = os.environ["THUNDERID_CA_CERT"]  # explicit trust; TLS verification stays on
    audience = os.getenv("API_AUDIENCE", f"http://localhost:{API_PORT}/api")
    verifier = JWTVerifier(jwks_uri=f"{base}/oauth2/jwks", issuer=base, audience=audience,
                           algorithm=os.getenv("THUNDERID_JWT_ALG", "RS256"),
                           http_client=httpx2.AsyncClient(verify=ca, timeout=10))
    allow = Allowlist.from_env()
    # Without a dashboard client the allowlist is empty: every protected request is refused and
    # the sign-in page explains what is missing. There is no fallback sign-in.
    oidc = None if not allow.dashboard_clients else OidcSettings(issuer=base, client_id=sorted(allow.dashboard_clients)[0],
                        redirect_uri=f"http://localhost:{API_PORT}/api/auth/callback",
                        resource=audience, scopes=API_SCOPES, ca_file=ca)
    store = Store()
    gw = ServiceGateway.local(PORTS, os.environ["SERVICES_CONTROL_TOKEN"])
    info = {"identity_provider": base, "api_audience": audience, "mcp_resource": os.getenv("MCP_SERVER_URL"),
            "model": os.getenv("OLLAMA_MODEL", "qwen3.5:4b"), "ollama": os.getenv("OLLAMA_BASE_URL"),
            "approval_ttl_seconds": store.approval_ttl, "data": "synthetic (simulated services)",
            "delegation": "not used (see docs/permissions.md)"}
    app = create_app(verifier, store, gw, allow, oidc, info, ROOT / "frontend" / "dist")

    @asynccontextmanager
    async def lifespan(_app):
        task = asyncio.create_task(run_forever(store, gw, float(os.getenv("MONITOR_INTERVAL", "3"))))
        yield
        task.cancel()

    app.router.lifespan_context = lifespan
    return app


if __name__ == "__main__":
    try:
        app = build()
    except KeyError as e:
        sys.exit(f"Missing {e} in .env (see .env.example)")
    uvicorn.run(app, host="127.0.0.1", port=API_PORT, log_level="warning")
