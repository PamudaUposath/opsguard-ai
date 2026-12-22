"""Run the OpsGuard backend on http://127.0.0.1:8001 (needs ThunderID, .env, and services.run_all).

Run: uv run python -m backend.run
"""

import os
import sys

import httpx
import uvicorn
from dotenv import load_dotenv
from fastmcp.server.auth.providers.jwt import JWTVerifier

from backend.app import create_app
from backend.db import Database
from services.run_all import PORTS


def build():
    load_dotenv()
    base = os.environ["THUNDERID_BASE_URL"].rstrip("/")
    ca = os.environ["THUNDERID_CA_CERT"]  # explicit trust; TLS verification stays on
    verifier = JWTVerifier(
        jwks_uri=f"{base}/oauth2/jwks", issuer=base,
        audience=os.getenv("API_AUDIENCE", "http://localhost:8001/api"),
        algorithm=os.getenv("THUNDERID_JWT_ALG", "RS256"),
        http_client=httpx.AsyncClient(verify=ca, timeout=10))
    clients = {n: httpx.AsyncClient(base_url=f"http://127.0.0.1:{p}", timeout=5) for n, p in PORTS.items()}
    return create_app(verifier, Database(os.getenv("OPSGUARD_DB", "data/opsguard.db")), clients)


if __name__ == "__main__":
    try:
        app = build()
    except KeyError as e:
        sys.exit(f"Missing {e} in .env")
    uvicorn.run(app, host="127.0.0.1", port=8001, log_level="warning")
