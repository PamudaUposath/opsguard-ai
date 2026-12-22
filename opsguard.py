"""Start OpsGuard with one command. Safe to run again: a second copy sees the first and exits.

Run: uv run python opsguard.py       (Ctrl+C stops everything this command started)

Starts ThunderID (Docker, data kept), Ollama if it is not running, the simulated services, the
MCP server, the API with dashboard and monitor, and both agents. Parts whose ThunderID identity
is not configured yet are skipped with a message; nothing falls back to a fake identity.
"""

import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent
LOCK_PORT = 8009  # held while running, so only one copy starts the parts
URL = "http://localhost:8001"


def port_open(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def wait(check, seconds: float) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.5)
    return False


def thunderid_up() -> bool:
    base, ca = os.getenv("THUNDERID_BASE_URL", ""), os.getenv("THUNDERID_CA_CERT", "")
    try:
        ctx = ssl.create_default_context(cafile=ca)
        with urllib.request.urlopen(f"{base}/.well-known/openid-configuration", timeout=3, context=ctx) as r:
            return r.status == 200
    except (OSError, ValueError, urllib.error.URLError):
        return False


def services_running() -> bool:
    """True only if all three ports answer as the matching OpsGuard simulated service."""
    try:
        for port, name in ((9001, "orders"), (9002, "payments"), (9003, "inventory")):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as r:
                    body = r.read()
            except urllib.error.HTTPError as e:
                body = e.read()  # an unhealthy service answers with an error status
            if json.loads(body).get("service") != name:
                return False
        return True
    except (OSError, ValueError, AttributeError):
        return False


def start_thunderid() -> None:
    if thunderid_up():
        return print("ThunderID     already running")
    docker = shutil.which("docker")
    if not docker or subprocess.run([docker, "info"], capture_output=True).returncode:
        return print("ThunderID     NOT RUNNING: start Docker Desktop, then run this again")
    subprocess.run([docker, "compose", "-f", str(ROOT / "infra/thunderid/compose.yaml"), "up", "-d"],
                   capture_output=True)
    print("ThunderID     " + ("started" if wait(thunderid_up, 60) else
                              "NOT READY: check Docker Desktop and THUNDERID_CA_CERT (docs/setup.md)"))


def main() -> int:
    os.chdir(ROOT)
    if hasattr(signal, "SIGBREAK"):  # Ctrl+Break stops everything too, not only this process
        signal.signal(signal.SIGBREAK, signal.default_int_handler)
    load_dotenv(ROOT / ".env")
    if len(os.getenv("SERVICES_CONTROL_TOKEN", "")) < 16:
        print("SERVICES_CONTROL_TOKEN is missing in .env. See docs/setup.md.")
        return 1
    lock = socket.socket()
    try:
        if sys.platform == "win32":
            lock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        lock.bind(("127.0.0.1", LOCK_PORT))
        lock.listen(1)
    except OSError:
        print(f"OpsGuard is already running. Open {URL}")
        return 0
    reuse = services_running()
    busy = [p for p in (8000, 8001, *(() if reuse else (9001, 9002, 9003))) if port_open(p)]
    if busy:
        print(f"Ports already in use: {busy}. Stop the program using them, then run this again.")
        return 1
    if not (ROOT / "frontend/dist/index.html").exists():
        print("Dashboard is not built. Run: npm --prefix frontend ci && npm --prefix frontend run build")
        return 1

    start_thunderid()
    children: dict[str, subprocess.Popen] = {}
    commands: dict[str, list[str]] = {}
    logs = ROOT / "logs"
    logs.mkdir(exist_ok=True)

    def launch(name: str, *cmd: str) -> None:
        commands[name] = list(cmd)
        with open(logs / f"{name}.log", "a", encoding="utf-8") as out:
            children[name] = subprocess.Popen(cmd, cwd=ROOT, stdout=out, stderr=subprocess.STDOUT,
                                              env={**os.environ, "PYTHONUNBUFFERED": "1", "PYTHONUTF8": "1"})

    def module(name: str, mod: str, port: int | None = None) -> None:
        launch(name, sys.executable, "-m", mod)
        ready = wait(lambda: port_open(port), 40) if port else True
        print(f"{name:<13} {'started' if ready else f'NOT READY: see logs/{name}.log'}")

    try:
        if port_open(11434):
            print("ollama        already running")
        elif shutil.which("ollama"):
            launch("ollama", shutil.which("ollama"), "serve")
            print("ollama        " + ("started" if wait(lambda: port_open(11434), 30) else "NOT READY: see logs/ollama.log"))
        else:
            print("ollama        NOT INSTALLED: investigations will fail visibly")
        if reuse:
            print("services      already running (started separately, so Ctrl+C here leaves them on)")
        else:
            module("services", "services.run_all", 9003)
        module("api", "backend.run", 8001)
        inv, rec = (all(os.getenv(f"{p}_{k}") for k in ("CLIENT_ID", "CLIENT_SECRET")) for p in ("INVESTIGATOR", "RECOVERY"))
        if inv and rec:
            module("mcp", "mcp_server.server", 8000)
            module("investigator", "agents.investigator")
            module("recovery", "agents.recovery")
        else:
            print("mcp, agents   SKIPPED: agent identities are not in .env yet (docs/setup.md)")
        if not os.getenv("DASHBOARD_CLIENT_ID"):
            print("sign-in       NOT CONFIGURED: DASHBOARD_CLIENT_ID is not in .env yet (docs/setup.md)")
        print(f"\nOpen {URL}\nPress Ctrl+C to stop.")
        restarts: dict[str, int] = {}
        while True:
            time.sleep(1)
            for name, p in list(children.items()):
                if p.poll() is None:
                    continue
                restarts[name] = restarts.get(name, 0) + 1
                if restarts[name] > 3:
                    print(f"{name} keeps stopping; gave up. See logs/{name}.log")
                    del children[name]
                else:
                    print(f"{name} stopped (exit {p.returncode}); starting it again")
                    launch(name, *commands[name])
    except KeyboardInterrupt:
        print("\nStopping…")
        return 0
    finally:
        for p in children.values():
            if p.poll() is None:
                p.terminate()
        for p in children.values():
            try:
                p.wait(8)
            except subprocess.TimeoutExpired:
                p.kill()
        lock.close()


if __name__ == "__main__":
    sys.exit(main())
