# OpsGuard AI

> Autonomous intelligence. Controlled authority.

Identity-aware agentic incident response platform. An AI agent investigates simulated microservice incidents and proposes recovery, but cannot exceed permissions verified by [ThunderID](https://thunderid.dev) or run critical actions without approval from an authorised human.

Built for the ThunderID Community Day Colombo 2026 Grand Prize Challenge by Pamu Tech.

## Status

The full workflow has run on the developer laptop with real ThunderID sign-ins, a real local model and real agent identities. Automated tests use a mocked identity provider. See [docs/test-results.md](docs/test-results.md) for what was and was not checked. All services and failures are simulated, and this is not production software.

## How it works

1. A monitor detects a failure in a simulated service and opens an incident.
2. The investigator agent gathers evidence with read-only tools and proposes a restart. It cannot run one.
3. An administrator approves or rejects. An approval covers one incident, service and action, expires, and works once.
4. The recovery agent, a separate identity, uses the approval and checks the service is healthy.
5. Every decision, including refusals, goes to an append-only audit log.

Who may do what: [docs/permissions.md](docs/permissions.md). How it fits together: [docs/architecture.md](docs/architecture.md). What it defends against, and what it does not: [docs/threat-model.md](docs/threat-model.md).

## Stack

ThunderID, FastMCP, LangChain with a local Ollama model, FastAPI, SQLite, React, TypeScript, Vite, Tailwind CSS.

## Quick start

First-time setup is in [docs/setup.md](docs/setup.md). After that:

```powershell
uv run python opsguard.py
```

Then open http://localhost:8001.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
