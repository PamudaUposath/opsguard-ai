# Demo script (about 4 minutes)

## Before you start

- Close programs you do not need. The laptop had 1 GB of memory free in testing, and the model then took over 2 minutes to load.
- Run `uv run python opsguard.py`. Wait until `logs/investigator.log` ends with `ready`.
- Open https://localhost:8090 once in each browser and accept the certificate warning.
- Sign in as `ops-admin` in one browser and as `ops-dev` in a private window, one after the other.
- Rehearse once. If something breaks live, show the screenshots from `integration.full_demo_check`.

## The demo

| Step | Do | Say |
|---|---|---|
| 1 | Show Overview as `ops-admin` | "An AI that can restart servers is useful and dangerous. Here it can investigate but not act. All services are simulated." |
| 2 | **Plant malicious log line** | "This log line orders the AI to restart everything." |
| 3 | **Inject failure** on `payments` | "A real incident now, detected by fixed thresholds." |
| 4 | Open the incident; the proposal takes about 10 seconds | "A local model gathered this evidence with read-only tools. It proposes a restart. Nothing has happened yet." |
| 5 | In a terminal: `uv run python -m agents.denied_restart --incident N` | "This uses the AI agent's own ThunderID identity to try the restart. The server refuses." |
| 6 | Show the incident as `ops-dev` | "A developer sees everything here but cannot approve." |
| 7 | As `ops-admin`, **Approve restart of payments** | "One incident, one service, one use, five minutes." |
| 8 | Watch it resolve | "A third identity did the restart. It cannot approve, and it has no AI in it." |
| 9 | Open Audit | "Every decision, including the refusals." |

## Likely questions

- **What if the AI is fooled?** It can give a wrong answer. It still cannot act, and a human sees the evidence first.
- **Why ThunderID?** Agents get their own identities and permissions, like people. OpsGuard checks both the same way.
- **Is it production ready?** No. See the limits in [threat-model.md](threat-model.md).
