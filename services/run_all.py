"""Start the three simulated services on 127.0.0.1 (orders 9001, payments 9002, inventory 9003).

Run: uv run python -m services.run_all     (Ctrl+C stops all)
Requires SERVICES_CONTROL_TOKEN in .env (>= 16 chars). Generate one with:
    python -c "import secrets; print(secrets.token_urlsafe(32))"
Services bind to localhost only.
"""

import asyncio
import os
import sys

import uvicorn
from dotenv import load_dotenv

from services.app import SERVICES, create_app

PORTS = {"orders": 9001, "payments": 9002, "inventory": 9003}


async def main() -> None:
    load_dotenv()
    token = os.getenv("SERVICES_CONTROL_TOKEN", "")
    if len(token) < 16:
        sys.exit("Set SERVICES_CONTROL_TOKEN (>= 16 chars) in .env. See docstring for a generator command.")
    servers = [uvicorn.Server(uvicorn.Config(create_app(n, token), host="127.0.0.1", port=PORTS[n],
                                             log_level="warning")) for n in SERVICES]
    print("Simulated services (synthetic): " + ", ".join(f"{n}:{PORTS[n]}" for n in SERVICES))
    await asyncio.gather(*(s.serve() for s in servers))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
