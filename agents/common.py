"""Shared agent plumbing: each agent gets its OWN ThunderID token (client credentials).

The token is cached until shortly before it expires, never printed, never logged and never
given to the model. TLS verification stays on (ThunderID's local CA file is trusted).
"""

import os
import time

import httpx


class TokenSource:
    def __init__(self, base_url: str, client_id: str, client_secret: str, resource: str, scopes: list[str],
                 ca_file: str | None, min_valid: float = 30):
        if not client_id or not client_secret:
            raise SystemExit("agent client ID/secret missing in .env (see .env.example)")
        self._base, self._cid, self._secret = base_url.rstrip("/"), client_id, client_secret
        self._resource, self._scopes, self._ca = resource, scopes, ca_file
        self._min_valid = min_valid  # seconds a returned token must still last
        self._token: str | None = None
        self._renew_at = 0.0

    @classmethod
    def from_env(cls, prefix: str, scopes: list[str], min_valid: float = 30) -> "TokenSource":
        return cls(os.environ["THUNDERID_BASE_URL"], os.getenv(f"{prefix}_CLIENT_ID", ""),
                   os.getenv(f"{prefix}_CLIENT_SECRET", ""), os.environ["MCP_SERVER_URL"], scopes,
                   os.environ["THUNDERID_CA_CERT"], min_valid)

    def get(self) -> str:
        if self._token and time.time() < self._renew_at:
            return self._token
        r = httpx.post(f"{self._base}/oauth2/token", auth=(self._cid, self._secret), verify=self._ca or True,
                       timeout=15, data={"grant_type": "client_credentials", "resource": self._resource,
                                         "scope": " ".join(self._scopes)})
        if r.status_code != 200:
            # The error body is ThunderID's OAuth error (no secret); the token is never shown.
            raise RuntimeError(f"token request failed: HTTP {r.status_code} {r.text[:200]}")
        body = r.json()
        lifetime = int(body.get("expires_in", 300))
        # Short-lived tokens: renew at half-life at the latest, not on every call.
        self._token, self._renew_at = body["access_token"], time.time() + lifetime - min(self._min_valid, lifetime / 2)
        return self._token
