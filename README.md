# OpsGuard AI

**An AI agent that can investigate an outage, but cannot act without a human's approval. ThunderID signs in the people and gives every agent its own identity.**

[![CI](https://github.com/PamudaUposath/opsguard-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/PamudaUposath/opsguard-ai/actions/workflows/ci.yml)
[![Licence: Apache 2.0](https://img.shields.io/badge/licence-Apache%202.0-blue.svg)](LICENSE)

Built by Pamu Tech for the grand prize challenge of the [ThunderID](https://thunderid.dev) Agentic AI Community Day, Colombo 2026.

**Read the story:** [Who Controls the AI Agent? Building Identity-Aware Incident Response with ThunderID and MCP](https://medium.com/@pamudaugoonatilake/who-controls-the-ai-agent-building-identity-aware-incident-response-with-thunderid-and-mcp-df9cb790d906)

![Resolved incident showing which identity proposed, approved and ran the restart, and the investigator's blocked attempt](docs/images/blog/07-incident-resolved.png)

*One incident, three identities: an AI agent proposed the restart, a person approved it, and a separate agent ran it. The AI agent's own attempt to restart was refused.*

## The problem

An AI agent can read logs faster than a tired engineer, so it is tempting to let it fix things too. But anyone who can write to a log can try to give the agent instructions. If that agent also has the power to restart services, one line of text might be enough to misuse it.

OpsGuard splits that power between identities: **the AI investigates and proposes, a human decides, and a different identity acts.**

## How ThunderID fits in

ThunderID is the source of every identity in OpsGuard, for people and for agents.

| Identity | How it signs in | Can read | Can approve | Can restart |
|---|---|---|---|---|
| Administrator (person) | authorization code + PKCE | yes | **yes** | no |
| Developer (person) | authorization code + PKCE | yes | no | no |
| Investigator (AI agent) | client credentials | yes | no | no |
| Recovery (agent without AI) | client credentials | approved requests only | no | **only with a valid approval** |

- **People sign in on ThunderID's own page.** OpsGuard never sees a password, and the browser never receives a token, only a session cookie. Code: [`backend/session.py`](backend/session.py).
- **Agents are not people in disguise.** Each has its own ThunderID agent identity, secret and role. Code: [`agents/common.py`](agents/common.py).
- **Every protected request is verified on the server:** signature, issuer, audience, expiry, identity type and permission. Code: [`security/identity.py`](security/identity.py), [`backend/auth.py`](backend/auth.py) and [`mcp_server/server.py`](mcp_server/server.py).
- **Two audiences.** A token for the dashboard API is refused by the agents' MCP server, and the reverse.
- **One command creates the setup** in ThunderID through its management API: resource servers, agents, users, roles and the dashboard app. Code: [`scripts/setup_identities.py`](scripts/setup_identities.py).

| Sign in with ThunderID | A developer sees the evidence but cannot approve |
|---|---|
| ![ThunderID sign-in page](docs/images/blog/01-thunderid-sign-in.png) | ![Incident page telling the developer that only an administrator can approve or reject](docs/images/blog/05-developer-cannot-approve.png) |

## How it works

```mermaid
flowchart LR
  People([Administrator and developer]) -->|browser| API[API and dashboard]
  API <-->|sign-in| TID[ThunderID]
  Inv[Investigator agent] & Rec[Recovery agent] -->|own token| MCP[MCP server]
  Inv & Rec -->|client credentials| TID
  Inv <--> LLM[Local model in Ollama]
  API & MCP --> DB[(SQLite)]
  API & MCP --> SVC[Simulated services]
```

1. A monitor detects a failure in a simulated service and opens an incident.
2. The investigator gathers evidence with read-only tools and proposes a restart.
3. An administrator approves or rejects. An approval covers one incident, one service and one action. It expires, and it works once.
4. The recovery agent uses the approval, restarts the service and checks that it is healthy.
5. Decisions and refusals go to an append-only audit log.

## Try it

You need Docker Desktop, [uv](https://docs.astral.sh/uv/), Node.js 24 and [Ollama](https://ollama.com). It was built and tested on Windows 11. No paid AI service is used.

1. Follow the [setup guide](docs/setup.md) once. It starts ThunderID and creates the identities.
2. Start everything:

   ```powershell
   uv run python opsguard.py
   ```

3. Open http://localhost:8001, choose **Sign in with ThunderID** and sign in as `ops-admin`.
4. Click **Plant malicious log line**, then **Inject failure**. Open the incident and wait for the proposal.
5. Try the restart with the AI agent's own identity, using the incident number from the dashboard. The server refuses it:

   ```powershell
   uv run python -m agents.denied_restart --incident 1
   ```

6. Approve the restart and watch the incident resolve. The [demo script](docs/demo-script.md) has the full walkthrough.

## Does it work?

| Check | What is real | Result |
|---|---|---|
| Full demo in a browser, from sign-in to verified recovery | ThunderID, AI model, agents | 11/11 |
| Agent identities: altered and wrong-audience tokens, refused restart, replayed approval | ThunderID tokens | 19/19 |
| Automated tests (`uv run pytest -q`) | mocked identity and scripted model | 146 passed |

Details, including problems found and what was not checked: [test results](docs/test-results.md).

## Limits

- The services, metrics and failures are simulated. The sign-ins, tokens, permission checks and AI model are real.
- It runs on one laptop and is not production software.
- A misled model can still give bad advice, and a person could approve it. OpsGuard limits what the AI can do, not what it can say.

## Read more

- [Blog post on Medium](https://medium.com/@pamudaugoonatilake/who-controls-the-ai-agent-building-identity-aware-incident-response-with-thunderid-and-mcp-df9cb790d906): the story, the code and what I learned
- [Architecture](docs/architecture.md)
- [Identities and permissions](docs/permissions.md)
- [Threat model](docs/threat-model.md)
- [Contributing](CONTRIBUTING.md) and [security policy](SECURITY.md)

**Built with** ThunderID, FastMCP, LangChain, Ollama, FastAPI, SQLite, React, TypeScript, Vite and Tailwind CSS.

Licensed under the [Apache License 2.0](LICENSE).
