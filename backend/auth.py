"""OpsGuard API authentication and authorisation (humans only), with audit of every decision.

Authority comes only from verified token claims: signature, issuer, audience and expiry
(JWTVerifier), then security.identity.classify (exp/sub/client_id present, not delegated,
dashboard client only, never a client_credentials token), then one required scope.
"""

import re
import uuid

from fastapi import HTTPException, Request

from backend.session import COOKIE
from security.identity import Identity, classify

CSRF_HEADER_VALUE = "OpsGuard"  # cookie-authenticated writes must send X-Requested-With: OpsGuard

# Permission handles on the ThunderID resource server "OpsGuard API" (docs/permissions.md)
SERVICES_READ = "services-read"
LOGS_READ = "logs-read"
INCIDENTS_READ = "incidents-read"
INVESTIGATION_RUN = "investigation-run"
RECOVERY_APPROVE = "recovery-approve"
AUDIT_READ = "audit-read"
DEMO_CONTROL = "demo-control"
API_SCOPES = [SERVICES_READ, LOGS_READ, INCIDENTS_READ, INVESTIGATION_RUN, RECOVERY_APPROVE, AUDIT_READ,
              DEMO_CONTROL]

# Roles as configured in the ThunderID console. Neither human role can restart a service:
# services-restart exists only on the MCP resource server, for the recovery agent.
ROLE_MATRIX = {
    "administrator": [SERVICES_READ, LOGS_READ, INCIDENTS_READ, INVESTIGATION_RUN, RECOVERY_APPROVE, AUDIT_READ,
                      DEMO_CONTROL],
    "developer": [SERVICES_READ, LOGS_READ, INCIDENTS_READ, INVESTIGATION_RUN],
}

_CID = re.compile(r"^[A-Za-z0-9-]{8,64}$")
_UNAUTHENTICATED = {"missing_token", "invalid_token", "missing_exp", "missing_subject", "missing_client_id"}


def correlation_id(request: Request) -> str:
    supplied = request.headers.get("x-correlation-id", "")
    cid = supplied if _CID.match(supplied) else uuid.uuid4().hex
    request.state.correlation_id = cid
    return cid


def guard(scope: str | None, action: str, audit_allow: bool = True):
    """FastAPI dependency: authenticate a human, require `scope` (None = any valid human), audit.
    Denials are always audited. audit_allow=False skips the 'allow' row for read endpoints the
    dashboard polls every few seconds, so the audit log stays readable."""

    async def dependency(request: Request) -> Identity:
        cid = correlation_id(request)
        store, allow = request.app.state.store, request.app.state.allow
        target = request.url.path

        def deny(reason: str, ident: Identity | None = None):
            store.audit(cid, ident.subject if ident else "anonymous", ident.kind if ident else "unknown",
                        action, target, "deny", reason)
            status = 401 if reason in _UNAUTHENTICATED else 403
            raise HTTPException(status_code=status, detail=reason,
                                headers={"WWW-Authenticate": "Bearer"} if status == 401 else None)

        header = request.headers.get("authorization", "")
        if header.lower().startswith("bearer ") and header[7:].strip():
            token = header[7:].strip()
        else:  # dashboard: server-side session (backend/session.py)
            token = request.app.state.sessions.token(request.cookies.get(COOKIE))
            if token and request.method not in ("GET", "HEAD", "OPTIONS") \
                    and request.headers.get("x-requested-with") != CSRF_HEADER_VALUE:
                deny("csrf_header_missing")
        if not token:
            deny("missing_token")
        access = await request.app.state.verifier.load_access_token(token)
        ident, reason = classify(access, allow, "api")
        if ident is None:
            deny(reason)
        if scope and not ident.has(scope):
            deny(f"missing_scope:{scope}", ident)
        if audit_allow:
            store.audit(cid, ident.subject, ident.kind, action, target, "allow", f"scope:{scope or 'any'}")
        request.state.identity = ident
        return ident

    return dependency
