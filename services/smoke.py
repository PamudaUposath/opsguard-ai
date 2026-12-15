"""M1 smoke test: inject a failure, detect it, restart, verify recovery.

Prerequisites: `uv run python -m services.run_all` running in another window.
Run: uv run python -m services.smoke [http500|latency|pressure]   (default http500)
Uses only synthetic services on localhost. PASS = every step below is observed.
"""

import asyncio
import os
import sys

import httpx
from dotenv import load_dotenv

from services.detector import check_service
from services.run_all import PORTS

TARGET = "payments"
results: list[tuple[str, bool]] = []


def step(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok))
    print(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}")


async def main(mode: str) -> int:
    load_dotenv()
    token = os.getenv("SERVICES_CONTROL_TOKEN", "")
    if len(token) < 16:
        sys.exit("Set SERVICES_CONTROL_TOKEN in .env first.")
    ctl = {"X-Control-Token": token}
    clients = {n: httpx.AsyncClient(base_url=f"http://127.0.0.1:{p}", timeout=15) for n, p in PORTS.items()}
    try:
        for c in clients.values():
            await c.post("/control/reset", headers=ctl)
        for _ in range(6):
            await asyncio.gather(*(c.get("/work") for c in clients.values()))
        inc = {n: await check_service(c, n) for n, c in clients.items()}
        step("1 baseline: no incidents", all(v is None for v in inc.values()))

        r = await clients[TARGET].post("/control/fail", json={"mode": mode}, headers=ctl)
        step(f"2 inject {mode} into {TARGET}", r.status_code == 200)
        codes = [(await clients[TARGET].get("/work")).status_code for _ in range(6)]
        print(f"      /work status codes: {codes}")

        inc = {n: await check_service(c, n) for n, c in clients.items()}
        step(f"3 incident detected on {TARGET}", inc[TARGET] is not None,
             f"-> {inc[TARGET]['severity']}: {[s['signal'] for s in inc[TARGET]['signals']]}" if inc[TARGET] else "")
        step("4 other services unaffected", inc["orders"] is None and inc["inventory"] is None)
        logs = (await clients[TARGET].get("/logs?limit=20")).json()["logs"]
        step("5 evidence visible in logs", any(e["level"] in ("ERROR", "WARNING") for e in logs))

        r = await clients[TARGET].post("/control/restart", headers=ctl)
        step("6 simulated restart", r.status_code == 200 and r.json()["restarts"] >= 1)
        for _ in range(6):
            await clients[TARGET].get("/work")
        health = (await clients[TARGET].get("/health")).json()
        after = await check_service(clients[TARGET], TARGET)
        step("7 recovery verified: healthy, no incident", health["status"] == "healthy" and after is None,
             f"(status={health['status']}, restarts={health['restarts']})")
    except httpx.HTTPError as e:
        step("services reachable", False, f"({type(e).__name__}; is services.run_all running?)")
    finally:
        for c in clients.values():
            await c.aclose()
    ok = bool(results) and all(r[1] for r in results)
    print(f"RESULT: {'PASS' if ok else 'FAIL'} ({sum(r[1] for r in results)}/{len(results)})")
    return 0 if ok else 1


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "http500"
    if mode not in ("http500", "latency", "pressure"):
        sys.exit("mode must be http500, latency or pressure")
    sys.exit(asyncio.run(main(mode)))
