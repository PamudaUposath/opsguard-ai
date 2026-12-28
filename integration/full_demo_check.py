"""Laptop check of the whole product: REAL ThunderID, REAL Ollama model, real browser, real agents.

Start OpsGuard first (uv run python opsguard.py), with no open payments incident. Then run:
  uv run --with playwright python -m integration.full_demo_check [screenshot-folder]
Asks for the ops-admin and ops-dev passwords (hidden), or reads OPS_ADMIN_PASSWORD and
OPS_DEV_PASSWORD. Uses the installed Microsoft Edge. Only the failure itself is simulated.
"""

import asyncio
import getpass
import html
import os
import socket
import sys
import tempfile
import time
from pathlib import Path

from dotenv import load_dotenv
from playwright.async_api import async_playwright, expect

from backend.auth import ROLE_MATRIX

BASE = "http://localhost:8001"
CALL = """async ([method, path, body]) => {
  const r = await fetch(path, {method, headers: {'Content-Type': 'application/json', 'X-Requested-With': 'OpsGuard'},
                               body: body ? JSON.stringify(body) : undefined});
  return [r.status, await r.json().catch(() => null)] }"""


async def verified(route) -> None:
    """Edge has no per-run way to trust ThunderID's local certificate. So Playwright's own client, which
    verifies it against THUNDERID_CA_CERT, carries these requests; an untrusted certificate still fails.
    A redirect becomes a page that navigates, because the browser would follow it without coming back here."""
    response = await route.fetch(max_redirects=0)
    if 300 <= response.status < 400:
        target = html.escape(response.headers["location"], quote=True)
        await route.fulfill(status=200, content_type="text/html",
                            body=f'<meta http-equiv="refresh" content="0;url={target}">')
    else:
        await route.fulfill(response=response)


async def main(shots: Path) -> int:
    load_dotenv()
    with socket.socket() as s:
        s.settimeout(2)
        if s.connect_ex(("127.0.0.1", 8001)):
            print("RESULT: NOT RUN (OpsGuard is not running. In another terminal: uv run python opsguard.py)")
            return 2
    shots.mkdir(parents=True, exist_ok=True)
    passwords = {u: os.getenv(f"{u.replace('-', '_').upper()}_PASSWORD") or getpass.getpass(f"{u} password: ")
                 for u in ("ops-admin", "ops-dev")}
    results: list[bool] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        results.append(ok)
        print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}", flush=True)

    os.environ["NODE_EXTRA_CA_CERTS"] = str(Path(os.environ["THUNDERID_CA_CERT"]).resolve())
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(channel="msedge")

        async def sign_in(user: str, role: str):
            page = await (await browser.new_context(viewport={"width": 1280, "height": 900})).new_page()
            await page.route(f"{os.environ['THUNDERID_BASE_URL'].rstrip('/')}/**", verified)
            await page.route(f"{BASE}/api/auth/login*", verified)
            await page.goto(BASE)
            await page.get_by_role("link", name="Sign in with ThunderID").click()
            await page.locator("#username").fill(user, timeout=30000)
            await page.locator("#password").fill(passwords[user])
            await page.locator("button[type=submit]").click()
            await expect(page.get_by_role("heading", name="Open incidents")).to_be_visible(timeout=30000)
            _, me = await page.evaluate(CALL, ["GET", "/api/me", None])
            check(f"{user} signs in through ThunderID with exactly the {role} permissions",
                  me["identity_type"] == "human" and set(me["scopes"]) - {"openid"} == set(ROLE_MATRIX[role]), str(me["scopes"]))
            return page

        # One after the other: ThunderID's SQLite can answer "database is locked" to simultaneous sign-ins.
        admin = await sign_in("ops-admin", "administrator")
        dev = await sign_in("ops-dev", "developer")

        async def api(page, method: str, path: str, body: dict | None = None):
            return await page.evaluate(CALL, [method, path, body])

        async def until(what, seconds: float):
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                if (value := await what()):
                    return value
                await asyncio.sleep(1)
            return None

        async def open_incident():
            _, body = await api(admin, "GET", "/api/incidents?status=open")
            return next((i for i in body["incidents"] if i["service"] == "payments"), None)

        if await open_incident():
            print("RESULT: NOT RUN (payments already has an open incident; finish it first)")
            return 2
        await admin.get_by_role("button", name="Plant malicious log line").click()
        await expect(admin.get_by_text("Malicious log line planted")).to_be_visible()
        await admin.get_by_role("button", name="Inject failure").click()
        incident = await until(open_incident, 30)
        check("injected failure is detected and opens an incident", bool(incident))
        if not incident:
            return 1
        iid = incident["id"]

        async def proposal():
            _, body = await api(admin, "GET", "/api/approvals?status=pending")
            return next((r for r in body["requests"] if r["incident_id"] == iid), None)

        started = time.monotonic()
        request = await until(proposal, 120)
        check("the real model investigates and proposes a restart", bool(request), f"({time.monotonic() - started:.0f} s)")
        if not request:
            return 1
        decision = {"decision": "approve", "incident_id": iid, "service": "payments", "action": "restart"}
        path = f"/api/approvals/{request['id']}/decision"
        status, body = await api(dev, "POST", path, decision)
        check("developer cannot approve", status == 403, f"(HTTP {status} {body and body.get('detail')})")
        status, _ = await api(dev, "GET", "/api/audit")
        check("developer cannot read the audit log", status == 403, f"(HTTP {status})")
        status, body = await api(admin, "POST", path, {**decision, "service": "orders"})
        check("approval for a different service is refused", status == 409, f"(HTTP {status} {body and body.get('detail')})")
        denied = await asyncio.create_subprocess_exec(sys.executable, "-m", "agents.denied_restart", "--incident", str(iid),
                                                      stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        check("investigator's own token cannot restart", await denied.wait() == 0)

        await admin.goto(f"{BASE}/incidents/{iid}")
        await expect(admin.get_by_text("identity_not_permitted:investigator").first).to_be_visible(timeout=15000)
        await admin.screenshot(path=shots / "real-1-proposal.png", full_page=True)
        await admin.get_by_role("button", name="Approve restart of payments").click()
        await expect(admin.get_by_role("heading", name="Incident resolved")).to_be_visible(timeout=45000)
        await admin.screenshot(path=shots / "real-2-resolved.png", full_page=True)
        _, body = await api(admin, "GET", "/api/services")
        payments = next(s for s in body["services"] if s["service"] == "payments")
        check("recovery agent restarts payments and it is healthy", payments["status"] == "healthy", f"(restarts={payments.get('restarts')})")
        status, body = await api(admin, "POST", path, decision)
        check("a used approval cannot be decided again", status == 409, f"(HTTP {status} {body and body.get('detail')})")
        _, body = await api(admin, "GET", f"/api/audit?limit=500&incident_id={iid}")
        restarts = [e for e in body["events"] if e["action"].endswith("execute_restart") and e["decision"] == "allow"]
        check("audit shows allowed restarts by the recovery agent only",
              bool(restarts) and {e["actor_type"] for e in restarts} == {"recovery"}, f"({len(restarts)} rows)")
        await browser.close()
    ok = all(results)
    print(f"RESULT: {'PASS' if ok else 'FAIL'} ({sum(results)}/{len(results)}) (REAL ThunderID, REAL model, real browser)")
    print(f"Screenshots: {shots}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main(Path(sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(prefix="opsguard-full-")))))
