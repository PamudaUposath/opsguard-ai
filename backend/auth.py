"""ThunderID bearer-token authentication and scope authorisation with audit logging.

Authority comes only from verified token claims (signature, issuer, audience, expiry, scope).
Every guarded request is audited, including denials.
"""

import re
import uuid
from dataclasses import dataclass

from fastapi import HTTPException, Request

# Permission handles (ThunderID resource server: OpsGuard API)
SERVICES_READ = "services-read"
METRICS_READ = "metrics-read"
LOGS_READ = "logs-read"
INCIDENTS_READ = "incidents-read"
RECOVERY_REQUEST = "recovery-request"
RECOVERY_APPROVE = "recovery-approve"
AUDIT_READ = "audit-read"

# Intended role mapping (configured in the ThunderID console; documented in docs/)
ROLE_MATRIX = {
    "viewer": [SERVICES_READ, METRICS_READ, INCIDENTS_READ],
    "developer": [SERVICES_READ, METRICS_READ, INCIDENTS_READ, LOGS_READ, RECOVERY_REQUEST],
    "admin": [SERVICES_READ, METRICS_READ, INCIDENTS_READ, LOGS_READ, RECOVERY_REQUEST,
              RECOVERY_APPROVE, AUDIT_READ],
}

_CID = re.compile(r"^[A-Za-z0-9-]{8,64}$")


@dataclass(frozen=True)
class Principal:
    subject: str
    client_id: str
    scopes: frozenset
    actor_type: str  # "agent" (client credentials) or "human"
    correlation_id: str


def _correlation_id(request: Request) -> str:
    supplied = request.headers.get("x-correlation-id", "")
    cid = supplied if _CID.match(supplied) else uuid.uuid4().hex
    request.state.correlation_id = cid
    return cid


def guard(scope: str | None, action: str):
    """FastAPI dependency: authenticate, require `scope` (None = any valid token), audit the decision."""

    async def dependency(request: Request) -> Principal:
        cid = _correlation_id(request)
        db = request.app.state.db
        target = request.url.path

        def deny(status: int, reason: str, actor: str = "anonymous", actor_type: str = "unknown"):
            db.audit(cid, actor, actor_type, action, target, "deny", reason)
            headers = {"WWW-Authenticate": "Bearer"} if status == 401 else None
            raise HTTPException(status_code=status, detail=reason, headers=headers)

        header = request.headers.get("authorization", "")
        if not header.lower().startswith("bearer ") or not header[7:].strip():
            deny(401, "missing_token")
        access = await request.app.state.verifier.load_access_token(header[7:].strip())
        if access is None:
            deny(401, "invalid_token")

        claims = access.claims or {}
        actor_type = "agent" if claims.get("grant_type") == "client_credentials" else "human"
        principal = Principal(subject=str(access.subject or claims.get("sub") or "unknown"),
                              client_id=str(access.client_id or ""), scopes=frozenset(access.scopes or []),
                              actor_type=actor_type, correlation_id=cid)
        if scope and scope not in principal.scopes:
            deny(403, f"missing_scope:{scope}", principal.subject, actor_type)
        db.audit(cid, principal.subject, actor_type, action, target, "allow", f"scope:{scope or 'any'}")
        request.state.principal = principal
        return principal

    return dependency
