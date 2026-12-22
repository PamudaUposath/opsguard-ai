"""Who is calling? One place that turns a verified ThunderID access token into an identity.

Signature, issuer, audience and (when present) expiry are verified first by FastMCP's
JWTVerifier. This module adds the checks it does not make:
- `exp`, `sub` and `client_id` must be present (JWTVerifier accepts a token without `exp`
  and falls back from client_id to sub);
- delegated tokens (`act` claim) are refused: OpsGuard does not use delegation;
- identity type. ThunderID 1.1 puts no agent/human claim in tokens, so the type comes from
  an explicit server-side allowlist of client IDs (docs/permissions.md):
    MCP server  -> only the two agent client IDs, with grant_type client_credentials;
    OpsGuard API -> only the dashboard client ID, never a client_credentials token.
"""

import os
from dataclasses import dataclass
from typing import Literal

from fastmcp.server.auth import AccessToken

HUMAN, INVESTIGATOR, RECOVERY = "human", "investigator", "recovery"
Kind = Literal["human", "investigator", "recovery"]


@dataclass(frozen=True)
class Identity:
    subject: str
    client_id: str
    kind: Kind
    scopes: frozenset[str]

    def has(self, scope: str) -> bool:
        return scope in self.scopes


@dataclass(frozen=True)
class Allowlist:
    dashboard_clients: frozenset[str]
    investigator_client: str
    recovery_client: str

    @classmethod
    def from_env(cls) -> "Allowlist":
        dash = {c.strip() for c in os.getenv("DASHBOARD_CLIENT_ID", "").split(",") if c.strip()}
        return cls(frozenset(dash), os.getenv("INVESTIGATOR_CLIENT_ID", "").strip(),
                   os.getenv("RECOVERY_CLIENT_ID", "").strip())

    @property
    def agent_clients(self) -> frozenset[str]:
        return frozenset(c for c in (self.investigator_client, self.recovery_client) if c)


def classify(access: AccessToken | None, allow: Allowlist,
             surface: Literal["api", "mcp"]) -> tuple[Identity | None, str]:
    """Return (identity, "ok") or (None, reason). Reasons are stable strings used in audit and tests."""
    if access is None:
        return None, "invalid_token"
    claims = access.claims or {}
    if not isinstance(claims.get("exp"), (int, float)):
        return None, "missing_exp"
    sub, cid = claims.get("sub"), claims.get("client_id")
    if not isinstance(sub, str) or not sub:
        return None, "missing_subject"
    if not isinstance(cid, str) or not cid:
        return None, "missing_client_id"
    if "act" in claims:
        return None, "delegated_token_not_accepted"
    grant = claims.get("grant_type")
    scopes = frozenset(access.scopes or [])

    if surface == "mcp":
        if grant != "client_credentials":
            return None, "not_an_agent_token"
        if cid == allow.investigator_client:
            kind: Kind = INVESTIGATOR
        elif cid == allow.recovery_client:
            kind = RECOVERY
        else:
            return None, "agent_not_allowlisted"
        return Identity(sub, cid, kind, scopes), "ok"

    if cid not in allow.dashboard_clients:
        return None, "client_not_allowlisted"
    if grant == "client_credentials" or cid in allow.agent_clients or sub in allow.agent_clients:
        return None, "not_a_human_token"
    return Identity(sub, cid, HUMAN, scopes), "ok"
