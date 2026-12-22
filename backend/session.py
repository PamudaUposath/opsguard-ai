"""Backend-for-frontend sign-in: OIDC authorization code + PKCE (S256) with ThunderID.

The dashboard never sees a token. The backend (a public client, no secret) runs the flow,
keeps the access token in memory and gives the browser an opaque HttpOnly, SameSite=Strict
session cookie. Each API request still re-verifies the stored token (signature, issuer,
audience, expiry) through the same guard as a bearer token.
Limits: sessions are in memory (a backend restart signs everyone out); one process only.
"""

import base64
import hashlib
import secrets
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlencode

import httpx

COOKIE = "opsguard_session"
STATE_COOKIE = "opsguard_signin"  # ties a sign-in to the browser that started it
STATE_TTL = 600
MAX_SESSIONS = 200


@dataclass
class OidcSettings:
    issuer: str            # e.g. https://localhost:8090
    client_id: str         # dashboard public client
    redirect_uri: str      # http://localhost:8001/api/auth/callback
    resource: str          # API audience, http://localhost:8001/api
    scopes: list[str]
    ca_file: str | None    # ThunderID local CA; TLS verification stays on


class SessionStore:
    def __init__(self):
        self._pending: dict[str, tuple[str, float, str]] = {}   # state -> (verifier, expires, next)
        self._sessions: dict[str, tuple[str, float]] = {}       # sid -> (access_token, expires)
        self._lock = threading.Lock()

    def begin(self, settings: OidcSettings, next_path: str) -> tuple[str, str]:
        """Start a sign-in. Returns (ThunderID URL, state)."""
        verifier = secrets.token_urlsafe(64)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        state = secrets.token_urlsafe(24)
        with self._lock:
            self._purge()
            self._pending[state] = (verifier, time.time() + STATE_TTL, next_path)
        url = f"{settings.issuer}/oauth2/authorize?" + urlencode({
            "response_type": "code", "client_id": settings.client_id, "redirect_uri": settings.redirect_uri,
            "scope": " ".join(["openid", *settings.scopes]), "state": state, "resource": settings.resource,
            "code_challenge": challenge, "code_challenge_method": "S256"})
        return url, state

    def take_state(self, state: str) -> tuple[str, str] | None:
        """Single use: a state value works once and only before it expires."""
        with self._lock:
            item = self._pending.pop(state, None)
        if item is None or item[1] < time.time():
            return None
        return item[0], item[2]

    async def exchange(self, settings: OidcSettings, code: str, verifier: str) -> dict:
        async with httpx.AsyncClient(verify=settings.ca_file or True, timeout=15) as http:
            r = await http.post(f"{settings.issuer}/oauth2/token", data={
                "grant_type": "authorization_code", "code": code, "redirect_uri": settings.redirect_uri,
                "client_id": settings.client_id, "code_verifier": verifier, "resource": settings.resource})
        if r.status_code != 200:
            raise ValueError(f"token exchange failed: HTTP {r.status_code}")
        return r.json()

    def create(self, access_token: str, expires_at: float) -> str:
        sid = secrets.token_urlsafe(32)
        with self._lock:
            self._purge()
            if len(self._sessions) >= MAX_SESSIONS:
                self._sessions.pop(next(iter(self._sessions)))
            self._sessions[sid] = (access_token, expires_at)
        return sid

    def token(self, sid: str | None) -> str | None:
        if not sid:
            return None
        with self._lock:
            item = self._sessions.get(sid)
        if item is None or item[1] < time.time():
            return None
        return item[0]

    def end(self, sid: str | None) -> None:
        with self._lock:
            self._sessions.pop(sid or "", None)

    def _purge(self) -> None:
        t = time.time()
        self._pending = {k: v for k, v in self._pending.items() if v[1] > t}
        self._sessions = {k: v for k, v in self._sessions.items() if v[1] > t}
