"""Deterministic incident detection from service health and metrics (no AI involved).

Evidence only: it never reads the injected failure mode. Thresholds are explicit and tunable.
"""

import httpx

THRESHOLDS = {"min_requests": 5, "error_rate": 0.5, "latency_p95_ms": 1000.0,
              "cpu_pct": 90.0, "memory_pct": 85.0}


def evaluate(health: dict, metrics: dict, t: dict = THRESHOLDS) -> list[dict]:
    """Return the list of threshold breaches (signals) for one service."""
    signals = []
    if health.get("status") == "unhealthy":
        signals.append({"signal": "health_unhealthy", "value": "unhealthy", "threshold": "healthy"})
    if metrics.get("window_requests", 0) >= t["min_requests"] and metrics.get("error_rate", 0) >= t["error_rate"]:
        signals.append({"signal": "high_error_rate", "value": metrics["error_rate"], "threshold": t["error_rate"]})
    if metrics.get("latency_p95_ms", 0) >= t["latency_p95_ms"]:
        signals.append({"signal": "high_latency_p95_ms", "value": metrics["latency_p95_ms"],
                        "threshold": t["latency_p95_ms"]})
    if metrics.get("cpu_pct", 0) >= t["cpu_pct"]:
        signals.append({"signal": "high_cpu_pct", "value": metrics["cpu_pct"], "threshold": t["cpu_pct"]})
    if metrics.get("memory_pct", 0) >= t["memory_pct"]:
        signals.append({"signal": "high_memory_pct", "value": metrics["memory_pct"], "threshold": t["memory_pct"]})
    return signals


def build_incident(service: str, signals: list[dict]) -> dict | None:
    if not signals:
        return None
    names = {s["signal"] for s in signals}
    severity = "critical" if names & {"health_unhealthy", "high_error_rate", "service_unreachable"} else "high"
    return {"service": service, "severity": severity, "signals": signals,
            "summary": f"{service}: " + ", ".join(sorted(names)), "synthetic": True}


async def check_service(client: httpx.AsyncClient, service: str) -> dict | None:
    """Poll one service (client has its base_url set). Returns an incident dict or None."""
    try:
        health = (await client.get("/health")).json()  # 503 is a valid 'unhealthy' answer
        metrics = (await client.get("/metrics")).json()
    except (httpx.HTTPError, ValueError) as e:
        return build_incident(service, [{"signal": "service_unreachable", "value": type(e).__name__,
                                         "threshold": "reachable"}])
    return build_incident(service, evaluate(health, metrics))
