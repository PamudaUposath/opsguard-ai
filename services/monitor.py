"""Deterministic monitor: polls services, opens and resolves incidents in db/store.py.

No AI and no identity token: it is trusted local system code that only reads service
health/metrics and writes incident state. It never restarts anything.
A new incident automatically queues an investigation (requested_by = system:monitor).
An incident is resolved only when the detector no longer reports signals; the resolution
says whether a verified, approved recovery preceded it.

Run on its own: uv run python -m services.monitor   (normally started by scripts/start)
"""

import asyncio
import os
import uuid

import httpx

from db.store import Store
from services.detector import build_incident, evaluate
from services.gateway import ServiceGateway

ACTOR, ACTOR_TYPE = "system:monitor", "system"


async def scan(store: Store, gw: ServiceGateway, auto_investigate: bool = True) -> dict:
    cid = uuid.uuid4().hex
    opened, resolved = [], []
    for name in gw.names:
        try:
            health, metrics = await gw.health(name), await gw.metrics(name)
            found = build_incident(name, evaluate(health, metrics))
            store.add_sample(name, health, metrics)
        except (httpx.HTTPError, ValueError) as e:
            found = build_incident(name, [{"signal": "service_unreachable", "value": type(e).__name__,
                                           "threshold": "reachable"}])
        current = store.open_incident(name)
        if found:
            iid, created = store.save_incident(found)
            if created:
                opened.append(iid)
                store.audit(cid, ACTOR, ACTOR_TYPE, "incident.opened", name, "allow", found["summary"], iid)
                if auto_investigate:
                    inv, reason = store.queue_investigation(iid, ACTOR)
                    store.audit(cid, ACTOR, ACTOR_TYPE, "investigation.queue", name,
                                "allow" if inv else "deny", reason, iid)
        elif current and not store.recovery_in_progress(current["id"]):  # else: decide on the next scan
            done = [r for r in store.list_requests("consumed", incident_id=current["id"])
                    if r["outcome_status"] == "succeeded"]
            resolution = (f"signals cleared after approved restart (request {done[0]['id']}, verified)"
                          if done else "signals cleared without a recovery action")
            if store.resolve_incident(current["id"], resolution):
                resolved.append(current["id"])
                store.audit(cid, ACTOR, ACTOR_TYPE, "incident.resolved", name, "allow", resolution, current["id"])
    return {"opened": opened, "resolved": resolved}


async def run_forever(store: Store, gw: ServiceGateway, interval: float = 3.0) -> None:
    while True:
        try:
            await scan(store, gw)
        except Exception as e:  # keep monitoring; the failure is visible in the log
            print(f"monitor: scan failed: {type(e).__name__}")
        await asyncio.sleep(interval)


def main() -> None:
    from dotenv import load_dotenv

    from services.run_all import PORTS
    load_dotenv()
    gw = ServiceGateway.local(PORTS, os.environ["SERVICES_CONTROL_TOKEN"])
    print("monitor: polling simulated services every 3 s")
    asyncio.run(run_forever(Store(), gw, float(os.getenv("MONITOR_INTERVAL", "3"))))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
