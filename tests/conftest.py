"""Shared fixtures for mocked tests: a local RSA key stands in for ThunderID (no network).

These prove OpsGuard's own enforcement logic only. Real ThunderID tokens are exercised by
integration/ and poc/ scripts on the laptop.
"""

import socket
import threading
import time

import httpx
import pytest
import uvicorn
from fastmcp.server.auth.providers.jwt import JWTVerifier, RSAKeyPair
from joserfc import jwt
from joserfc.jwk import RSAKey

from security.identity import Allowlist
from services.app import SERVICES, create_app as create_service
from services.gateway import ServiceGateway

ISS = "https://idp.test"
MCP_AUD = "http://localhost:8000/mcp"
API_AUD = "http://localhost:8001/api"
CONTROL = "test-control-token-0123456789"
CTL = {"X-Control-Token": CONTROL}
DASHBOARD, INVESTIGATOR_CID, RECOVERY_CID = "dashboard-client", "investigator-client", "recovery-client"
ALLOW = Allowlist(frozenset({DASHBOARD}), INVESTIGATOR_CID, RECOVERY_CID)

MCP_INVESTIGATOR_SCOPES = ["services-read", "logs-read", "incidents-read", "investigation-submit"]
MCP_RECOVERY_SCOPES = ["services-restart"]


class Tokens:
    def __init__(self):
        self.keys = RSAKeyPair.generate()
        self._key = RSAKey.import_key(self.keys.private_key.get_secret_value())

    def make(self, sub="user-1", client_id=DASHBOARD, scopes=(), aud=API_AUD, iss=ISS, exp=3600,
             grant_type="authorization_code", key=None, **extra) -> str:
        now = int(time.time())
        payload = {"sub": sub, "iss": iss, "aud": aud, "iat": now, "scope": " ".join(scopes), **extra}
        if exp is not None:
            payload["exp"] = now + exp
        if client_id is not None:
            payload["client_id"] = client_id
        if grant_type is not None:
            payload["grant_type"] = grant_type
        return jwt.encode({"alg": "RS256"}, payload, key or self._key)

    def other_key(self):
        return RSAKey.import_key(RSAKeyPair.generate().private_key.get_secret_value())

    def human(self, sub, scopes, **kw):
        return self.make(**{"sub": sub, "client_id": DASHBOARD, "scopes": scopes, "aud": API_AUD, **kw})

    def investigator(self, scopes=MCP_INVESTIGATOR_SCOPES, **kw):
        return self.make(**{"sub": "agent-investigator", "client_id": INVESTIGATOR_CID, "scopes": scopes,
                            "aud": MCP_AUD, "grant_type": "client_credentials", **kw})

    def recovery(self, scopes=MCP_RECOVERY_SCOPES, **kw):
        return self.make(**{"sub": "agent-recovery", "client_id": RECOVERY_CID, "scopes": scopes,
                            "aud": MCP_AUD, "grant_type": "client_credentials", **kw})

    def verifier(self, aud):
        return JWTVerifier(public_key=self.keys.public_key, issuer=ISS, audience=aud)


@pytest.fixture
def tokens():
    return Tokens()


@pytest.fixture
def services():
    """The three simulated services in-process, plus a gateway and direct test clients."""
    apps = {n: create_service(n, CONTROL, slow_seconds=0.05) for n in SERVICES}
    gw = ServiceGateway({n: httpx.AsyncClient(transport=httpx.ASGITransport(app=a), base_url="http://svc")
                         for n, a in apps.items()}, CONTROL)
    return apps, gw


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ServerThread:
    """Run an ASGI app on a real localhost port (needed for real MCP HTTP transport)."""

    def __init__(self, app, port: int | None = None):
        self.port = port or free_port()
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="warning"))
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self):
        self.thread.start()
        for _ in range(200):
            if self.server.started:
                return self
            time.sleep(0.025)
        raise RuntimeError("test server did not start")

    def __exit__(self, *exc):
        self.server.should_exit = True
        self.thread.join(timeout=5)
