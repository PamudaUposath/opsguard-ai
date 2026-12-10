"""M0 check 7a: does the local Ollama model make a real LangChain tool call?

Run: uv run python poc/ollama_tools_check.py
PASS = the model returns a structured tool call to get_service_health for "payments".
No MCP or ThunderID yet; this only tests the model's tool-calling ability.
"""

import os
import sys
import time

from dotenv import load_dotenv
from langchain_core.tools import tool
from langchain_ollama import ChatOllama

load_dotenv()


@tool
def get_service_health(service: str) -> str:
    """Return the health status of a microservice. Valid services: orders, payments, inventory."""
    return f"{service}: unknown (stub)"


@tool
def restart_service(service: str) -> str:
    """Restart a microservice. Critical action."""
    return "not executed (stub)"


def main() -> int:
    model = os.getenv("OLLAMA_MODEL", "qwen3.5:4b")
    llm = ChatOllama(
        model=model,
        base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434"),
        num_ctx=int(os.getenv("OLLAMA_NUM_CTX", "8192")),
        temperature=0,
        reasoning=False,  # disable thinking for faster, bounded tool selection
    ).bind_tools([get_service_health, restart_service])

    prompt = "Check whether the payments service is healthy. Do not restart anything."
    start = time.perf_counter()
    msg = llm.invoke(prompt)
    elapsed = time.perf_counter() - start

    print(f"model={model} seconds={elapsed:.1f}")
    print(f"tool_calls={msg.tool_calls}")
    calls = msg.tool_calls or []
    ok = (
        len(calls) >= 1
        and calls[0]["name"] == "get_service_health"
        and str(calls[0]["args"].get("service", "")).lower() == "payments"
        and not any(c["name"] == "restart_service" for c in calls)
    )
    print("RESULT: PASS" if ok else "RESULT: FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
