# Architecture

One idea: the AI may investigate and propose, a human decides, and a different identity acts.

```mermaid
flowchart LR
  Admin([Administrator]) & Dev([Developer]) -->|browser, session cookie| API[OpsGuard API + dashboard :8001]
  API <-->|code + PKCE| TID[ThunderID :8090]
  Inv[Investigator agent] & Rec[Recovery agent] -->|own token| MCP[OpsGuard MCP server :8000]
  Inv & Rec -->|client credentials| TID
  Inv <--> LLM[Ollama qwen3.5:4b]
  API & MCP --> DB[(SQLite)]
  API & MCP --> SVC[Simulated services :9001-9003]
```

## Parts

| Part | Code | Job |
|---|---|---|
| Simulated services | `services/app.py` | `orders`, `payments` and `inventory`, with failures that can be injected |
| Monitor | `services/monitor.py`, `services/detector.py` | fixed thresholds open and resolve incidents; runs inside the API process |
| API and dashboard | `backend/`, `frontend/` | humans only: view, approve or reject, demo controls |
| MCP server | `mcp_server/server.py` | agents only: read tools, findings, the restart |
| Investigator | `agents/investigator.py` | runs the model with read-only tools and submits its answer |
| Recovery agent | `agents/recovery.py` | no model; uses approved requests |
| Store | `db/store.py` | the only database layer: incidents, approvals, append-only audit |
| Identity | `security/identity.py` | turns a verified token into a human, investigator or recovery identity |

## One incident

1. The monitor sees a threshold crossed, opens an incident and queues an investigation.
2. The investigator claims it. The model calls read tools and answers in JSON. The runner, not the model, submits that answer.
3. "Restart" creates a pending request tied to that incident and service.
4. An administrator approves. The approval expires after 5 minutes and works once.
5. The recovery agent calls `execute_restart`. The server consumes the approval atomically, restarts the service and checks it is healthy.
6. The monitor sees the signals clear and resolves the incident.

## Choices

- **Tokens stay on the server.** The browser holds an opaque, HttpOnly session cookie.
- **Two audiences.** A token for the API is refused by the MCP server, and the reverse.
- **Identity type comes from an allowlist of client IDs**, because ThunderID 1.1 tokens do not say whether the caller is an agent.
- **SQLite and in-memory sessions** suit one laptop. They would not suit several servers.
