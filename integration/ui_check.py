"""Laptop check: drives the built dashboard in a real browser. MOCKED identity, temporary data.

Run: uv run --with playwright python -m integration.ui_check [screenshot-folder]
Uses the installed Microsoft Edge. Sessions are created inside this process with a throwaway
key; the product itself has no such path. The model's answer is scripted, everything after it
(MCP server, approval, recovery agent, monitor) is the real code.
"""

import asyncio
import contextlib
import json
import re
import sys
import tempfile
import time
from pathlib import Path

import httpx
import uvicorn
from fastmcp import Client
from langchain_core.messages import AIMessage
from playwright.async_api import async_playwright, expect

from agents import recovery
from agents.investigator import run_one
from backend.app import create_app
from backend.auth import ROLE_MATRIX
from backend.session import COOKIE
from db.store import ROOT, Store
from mcp_server.server import build_server
from services.app import SERVICES, create_app as service_app
from services.gateway import ServiceGateway
from services.monitor import scan
from tests.conftest import ALLOW, API_AUD, CONTROL, ISS, MCP_AUD, ServerThread, Tokens

PAGES = ["", "services", "incidents", "incidents/1", "investigations", "approvals", "audit", "settings"]


class Scripted:
    def bind_tools(self, tools):
        self.turn = 0
        return self

    async def ainvoke(self, msgs):
        self.turn += 1
        if self.turn == 1:
            return AIMessage(content="", tool_calls=[
                {"name": n, "args": {"service": "payments"}, "id": n} for n in ("get_service_health", "get_service_logs")])
        return AIMessage(content=json.dumps({
            "root_cause": "Database connection pool exhausted", "evidence": ["Health check reports unhealthy", "Logs repeat HTTP 500 database connection pool exhausted"],
            "uncertainty": "The logs do not show what exhausted the pool", "proposed_action": "restart", "rationale": "A restart clears the exhausted pool"}))


async def main(shots: Path) -> int:
    shots.mkdir(parents=True, exist_ok=True)
    t, results = Tokens(), []

    def check(name, ok, detail=""):
        results.append(ok)
        print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}")

    store = Store(Path(tempfile.mkdtemp(prefix="opsguard-ui-")) / "ui.db")
    gw = ServiceGateway({n: httpx.AsyncClient(transport=httpx.ASGITransport(app=service_app(n, CONTROL, 0.05)), base_url="http://svc") for n in SERVICES}, CONTROL)
    app = create_app(t.verifier(API_AUD), store, gw, ALLOW, None, {"model": "scripted-test-model", "approval_ttl_seconds": 300}, ROOT / "frontend/dist")
    mcp_app = build_server(t.verifier(MCP_AUD), ISS, "http://127.0.0.1", store, gw, ALLOW).http_app()

    async def background():
        while True:
            for s in SERVICES:
                await gw.traffic(s, 2)
            await scan(store, gw)
            await asyncio.sleep(0.4)

    with ServerThread(app) as web, ServerThread(mcp_app) as mcp_srv:
        base, mcp_url = f"http://127.0.0.1:{web.port}", f"http://127.0.0.1:{mcp_srv.port}/mcp"
        bg = asyncio.create_task(background())
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(channel="msedge")
            errors: list[str] = []

            async def session(sub, role, width=1280, height=900):
                ctx = await browser.new_context(viewport={"width": width, "height": height})
                if role:
                    sid = app.state.sessions.create(t.human(sub, ROLE_MATRIX[role]), time.time() + 3600)
                    await ctx.add_cookies([{"name": COOKIE, "value": sid, "url": base, "httpOnly": True, "sameSite": "Strict"}])
                page = await ctx.new_page()
                page.on("pageerror", lambda e: errors.append(str(e)))
                page.on("console", lambda m: errors.append(m.text) if m.type == "error" and "401" not in m.text else None)
                return page

            anon = await session("", None)
            await anon.goto(base)
            await expect(anon.get_by_text("Sign-in is not set up yet")).to_be_visible()
            check("signed-out visitor only gets the sign-in page", anon.url.endswith("/signin"))
            await anon.screenshot(path=shots / "signin.png")

            admin, dev = await session("user-admin", "administrator"), await session("user-dev", "developer")
            await admin.goto(base)
            await admin.get_by_role("button", name="Plant malicious log line").click()
            await expect(admin.get_by_text("Malicious log line planted")).to_be_visible()
            await admin.get_by_role("button", name="Inject failure").click()
            await expect(admin.get_by_role("link", name="payments incident 1")).to_be_visible(timeout=10000)
            check("administrator injects a failure and the monitor opens an incident", True)

            async with Client(mcp_url, auth=t.investigator()) as c:
                await run_one(c, Scripted(), "scripted-test-model")
                await c.call_tool("execute_restart", {"request_id": 1, "incident_id": 1, "service": "payments"}, raise_on_error=False)

            await dev.goto(f"{base}/incidents/1")
            await expect(dev.get_by_text("Only an administrator can approve")).to_be_visible()
            check("developer sees the proposal but no approve button", await dev.get_by_role("button", name="Approve").count() == 0)
            await dev.goto(base)
            await expect(dev.get_by_role("heading", name="Open incidents")).to_be_visible()
            check("developer has no demo controls", await dev.get_by_text("Demo controls").count() == 0)
            await dev.goto(f"{base}/audit")
            await expect(dev.get_by_text("does not include audit access")).to_be_visible()

            await admin.goto(f"{base}/incidents/1")
            await expect(admin.get_by_text("Blocked attempts")).to_be_visible()
            check("blocked investigator restart is shown", await admin.get_by_text("identity_not_permitted:investigator").count() > 0)
            await admin.screenshot(path=shots / "incident-pending.png", full_page=True)
            await admin.get_by_role("button", name="Approve restart of payments").click()
            await expect(admin.get_by_text("Approved, not yet used")).to_be_visible()
            async with Client(mcp_url, auth=t.recovery()) as c:
                done = await recovery.run_once(c)
            await expect(admin.get_by_role("heading", name="Incident resolved")).to_be_visible(timeout=10000)
            check("approved restart runs once and the incident resolves", len(done) == 1 and done[0]["succeeded"])

            for label, width in (("desktop", 1280), ("tablet", 768), ("phone", 375)):
                page = await session("user-admin", "administrator", width)
                bad = []
                for path in PAGES:
                    await page.goto(f"{base}/{path}")
                    await expect(page.locator("h1")).to_be_visible()
                    await expect(page.get_by_text(re.compile("^Loading"))).to_have_count(0)
                    if await page.evaluate("document.documentElement.scrollWidth > innerWidth"):
                        bad.append(path or "overview")
                    await page.screenshot(path=shots / f"{label}-{(path or 'overview').replace('/', '-')}.png", full_page=True)
                check(f"{label} {width}px: all {len(PAGES)} pages fit without sideways scrolling", not bad, str(bad or ""))
            await admin.get_by_role("button", name="Sign out").last.click()
            await expect(admin.get_by_role("heading", name="OpsGuard AI")).to_be_visible()
            check("sign-out ends the session", admin.url.endswith("/signin"))
            check("no browser errors", not errors, str(errors[:3] or ""))
            await browser.close()
        bg.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await bg
    print(f"RESULT: {'PASS' if all(results) else 'FAIL'} ({sum(results)}/{len(results)}) (real browser, MOCKED identity, scripted model)")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main(Path(sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(prefix="opsguard-shots-")))))
