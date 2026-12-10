"""Mocked-identity tests for the M0 MCP server (CI-safe).

Uses a locally generated RSA key instead of ThunderID, so these prove the server's
enforcement logic only. Real ThunderID integration is checked by poc/mcp_access_check.py.
"""

import socket
import threading
import time

import httpx
import pytest
import uvicorn
from fastmcp import Client
from fastmcp.server.auth.providers.jwt import JWTVerifier, RSAKeyPair

from mcp_server.poc_server import SCOPE_READ, SCOPE_RESTART, build_server

ISS = "https://idp.test"
AUD = "http://localhost:8000/mcp"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def env():
    keys = RSAKeyPair.generate()
    verifier = JWTVerifier(public_key=keys.public_key, issuer=ISS, audience=AUD)
    port = _free_port()
    app = build_server(verifier, ISS, f"http://127.0.0.1:{port}").http_app()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield keys, f"http://127.0.0.1:{port}/mcp"
    server.should_exit = True
    thread.join(timeout=5)


def _token(keys, scopes, aud=AUD, iss=ISS, exp=3600):
    return keys.create_token(issuer=iss, audience=aud, scopes=scopes, expires_in_seconds=exp)


def _status(url, token=None):
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "t", "version": "0"}}}
    return httpx.post(url, json=body, headers=headers, timeout=10)


def test_missing_token_rejected(env):
    _, url = env
    r = _status(url)
    assert r.status_code == 401
    assert "resource_metadata" in r.headers.get("www-authenticate", "")


@pytest.mark.parametrize("case", ["garbage", "wrong_aud", "wrong_iss", "expired", "other_key"])
def test_invalid_tokens_rejected(env, case):
    keys, url = env
    token = {
        "garbage": lambda: "not-a-jwt",
        "wrong_aud": lambda: _token(keys, [SCOPE_READ], aud="http://evil/mcp"),
        "wrong_iss": lambda: _token(keys, [SCOPE_READ], iss="https://evil"),
        "expired": lambda: _token(keys, [SCOPE_READ], exp=-60),
        "other_key": lambda: _token(RSAKeyPair.generate(), [SCOPE_READ]),
    }[case]()
    assert _status(url, token).status_code == 401


async def test_read_scope_allows_read_and_denies_restart(env):
    keys, url = env
    async with Client(url, auth=_token(keys, [SCOPE_READ])) as c:
        names = {t.name for t in await c.list_tools()}
        assert "get_service_health" in names
        assert "restart_service" not in names
        res = await c.call_tool("get_service_health", {"service": "payments"})
        assert res.data["service"] == "payments"
        with pytest.raises(Exception):
            await c.call_tool("restart_service", {"service": "payments"})


async def test_restart_scope_allows_restart(env):
    keys, url = env
    async with Client(url, auth=_token(keys, [SCOPE_READ, SCOPE_RESTART])) as c:
        res = await c.call_tool("restart_service", {"service": "payments"})
        assert res.data["service"] == "payments"


async def test_langchain_bridge_only_wraps_permitted_tools(env):
    from mcp_server.langchain_bridge import load_mcp_tools

    keys, url = env
    async with Client(url, auth=_token(keys, [SCOPE_READ])) as c:
        tools = {t.name: t for t in await load_mcp_tools(c)}
        assert set(tools) == {"get_service_health"}
        out = await tools["get_service_health"].ainvoke({"service": "payments"})
        assert '"service": "payments"' in out
