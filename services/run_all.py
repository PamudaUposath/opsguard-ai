"""Start the three simulated services on 127.0.0.1 (orders 9001, payments 9002, inventory 9003).

Run: uv run python -m services.run_all     (Ctrl+C stops all)
Requires SERVICES_CONTROL_TOKEN in .env (>= 16 chars). Generate one with:
    python -c "import secrets; print(secrets.token_urlsafe(32))"
Services bind to localhost only. A light synthetic request loop keeps error rate and latency
measurable; set SYNTHETIC_TRAFFIC_INTERVAL=0 to turn it off.
"""

import asyncio
import os
import sys

import httpx
import uvicorn
from dotenv import load_dotenv

from services.app import SERVICES, create_app

PORTS = {"orders": 9001, "payments": 9002, "inventory": 9003}


async def traffic(port: int, interval: float) -> None:
    async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", timeout=10) as c:
        while True:
            await asyncio.sleep(interval)
            try:
                await c.get("/work")
            except httpx.HTTPError:
                pass  # service starting or stopping


async def main() -> None:
    load_dotenv()
    token = os.getenv("SERVICES_CONTROL_TOKEN", "")
    if len(token) < 16:
        sys.exit("Set SERVICES_CONTROL_TOKEN (>= 16 chars) in .env. See docstring for a generator command.")
    servers = [uvicorn.Server(uvicorn.Config(create_app(n, token), host="127.0.0.1", port=PORTS[n],
                                             log_level="warning")) for n in SERVICES]
    print("Simulated services (synthetic): " + ", ".join(f"{n}:{PORTS[n]}" for n in SERVICES))
    interval = float(os.getenv("SYNTHETIC_TRAFFIC_INTERVAL", "2"))
    loops = [asyncio.create_task(traffic(p, interval)) for p in PORTS.values()] if interval > 0 else []
    await asyncio.gather(*(s.serve() for s in servers))
    for t in loops:
        t.cancel()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
