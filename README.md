# OpsGuard AI

> Autonomous intelligence. Controlled authority.

Identity-aware agentic incident response platform. An AI agent investigates simulated microservice incidents and proposes recovery, but cannot exceed permissions verified by [ThunderID](https://thunderid.dev) or run critical actions without approval from an authorised human.

Built for the ThunderID Community Day Colombo 2026 Grand Prize Challenge by Pamu Tech.

## Status

**Early development (milestone M0: environment and identity feasibility).** No features are working yet. See [PROGRESS.md](PROGRESS.md) for verified results.

## Planned stack

ThunderID · FastMCP · LangChain + `langchain-ollama` · Ollama (local) · FastAPI · SQLite · React + TypeScript + Vite + Tailwind · Docker Compose

## Quick start

Setup instructions will be added once milestone M0 is verified. To check your environment:

```bash
bash scripts/check_env.sh          # Linux / macOS / Git Bash
```
```powershell
powershell -ExecutionPolicy Bypass -File scripts\check_env.ps1   # Windows
```

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
