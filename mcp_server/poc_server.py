"""M0 proof of concept: FastMCP server protected by ThunderID access tokens.

Run: uv run python -m mcp_server.poc_server   (listens on http://127.0.0.1:8000/mcp)

Every request must carry a ThunderID JWT whose signature (JWKS), issuer, audience,
expiry and scopes are verified by the server. Tools return SYNTHETIC data only and
perform no real side effects in M0.
"""

import os
from typing import Literal

import httpx2
from dotenv import load_dotenv
from fastmcp import FastMCP
from fastmcp.server.auth import RemoteAuthProvider, TokenVerifier, require_scopes
from fastmcp.server.auth.providers.jwt import JWTVerifier

SCOPE_READ = "services-read"
SCOPE_RESTART = "services-restart"
Service = Literal["orders", "payments", "inventory"]


def build_server(verifier: TokenVerifier, authorization_server: str, base_url: str) -> FastMCP:
    auth = RemoteAuthProvider(
        token_verifier=verifier,
        authorization_servers=[authorization_server],
        base_url=base_url,
        scopes_supported=[SCOPE_READ, SCOPE_RESTART],
        resource_name="OpsGuard MCP",
    )
    mcp = FastMCP("OpsGuard MCP (M0 PoC)", auth=auth, mask_error_details=True)

    @mcp.tool(auth=require_scopes(SCOPE_READ))
    def get_service_health(service: Service) -> dict:
        """Return the health of a demo microservice (synthetic M0 data)."""
        return {"service": service, "status": "healthy", "synthetic": True}

    @mcp.tool(auth=require_scopes(SCOPE_RESTART))
    def restart_service(service: Service) -> dict:
        """Restart a demo microservice. Critical action (simulated in M0, no side effects)."""
        return {"service": service, "restarted": False, "note": "M0 simulation only"}

    return mcp


def from_env() -> FastMCP:
    load_dotenv()
    base = os.environ["THUNDERID_BASE_URL"].rstrip("/")
    verifier = JWTVerifier(
        jwks_uri=f"{base}/oauth2/jwks",
        issuer=base,
        audience=os.environ["MCP_SERVER_URL"],
        algorithm=os.getenv("THUNDERID_JWT_ALG", "RS256"),
        # Trust ThunderID's local certificate explicitly; TLS verification stays on.
        http_client=httpx2.AsyncClient(verify=os.environ["THUNDERID_CA_CERT"], timeout=10),
    )
    return build_server(verifier, base, "http://localhost:8000")


if __name__ == "__main__":
    from_env().run(transport="http", host="127.0.0.1", port=8000)
