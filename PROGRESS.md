# OpsGuard AI | Progress

**Milestone:** M0 (environment and identity feasibility): COMPLETE 2026-12-16 (8/8 checks passed).
**Current:** M1 COMPLETE 2026-12-16 (laptop: 24 pytest pass; services.smoke 7/7 in http500, latency, pressure). M2 in progress: batch 1 built (sandbox only).
**Last updated:** 2026-12-11

## Verified environment (user laptop, 2026-12-11)
- Windows 11 Home, PowerShell 5.1, 15.7 GB RAM, port 8090 free
- Git 2.55.0, Python 3.14.7 (system), uv 0.13.6, Node 24.19.0, npm 11.21.1
- Docker 29.9.3, Compose v5.7.0, Ollama 0.40.13
- `qwen3.5:4b` (4.2B, Q4_K_M) reports `tools` and `thinking`; real tool call verified (7a)

## Versions chosen (resolved with uv; install verified in clean env)
- Project Python 3.12 (uv-managed; avoids 3.14 wheel risk)
- langchain 1.5.3, langchain-ollama 1.2.0, fastmcp 4.2.8 (mcp 2.3.0), thunderid SDK 0.1.0
- ThunderID server v1.1.1 running in Docker; console login OK
- ThunderID facts: issuer `https://localhost:8090`, token `/oauth2/token`, JWKS `/oauth2/jwks`; scope handles `services-read`, `services-restart`

## M1 status
COMPLETE. Services (ports 9001-9003, localhost), detector, smoke script verified on laptop 2026-12-16.

## M2 status
- Built (sandbox: 41 pytest pass, mocked identity): backend/db.py (SQLite incidents + audit_events), backend/auth.py (token verify, scope guard, audit of allow and deny, correlation IDs), backend/app.py (/api/me, services, metrics, logs, incidents, scan, audit), backend/run.py, tests/test_backend.py.
- Scopes (hyphen handles): services-read, metrics-read, logs-read, incidents-read, recovery-request, recovery-approve, audit-read. Roles: viewer, developer, admin (see ROLE_MATRIX). services-restart stays on the MCP server for the recovery executor only.
- Pending: laptop pytest; ThunderID setup (OpsGuard API resource server, roles, 3 test users); real-token permission check.

## Known limits (not yet verified)
- Delegated user-to-agent token exchange not tested; do not claim it. M3 decides: verify support or use separate identities plus server-side user checks.
- Real-ThunderID checks (poc/*.py) run locally only; CI runs mocked tests.

## Decisions
- Dropped `langchain-mcp-adapters` 0.3.2: needs mcp<2, conflicts with fastmcp 4.2.8. MCP tools are wrapped for LangChain via the FastMCP client instead.
- Ollama on host; thinking disabled for tool selection (`reasoning=False`).
- ThunderID port bound to 127.0.0.1 only. TLS verification never disabled.

## Files changed (batches 2-4)
pyproject.toml, uv.lock, .python-version, .env.example, .gitignore, infra/thunderid/compose.yaml, poc/*.py, mcp_server/, tests/test_mcp_auth.py, ci.yml

## M0 pass/fail checks
| # | Check | Status |
|---|-------|--------|
| 1 | Human signs in to ThunderID (OIDC code + PKCE) | PASS 2026-12-16: admin saw both tools, simulated restart allowed. Before role assignment: scope `openid` only, no tools, restart refused |
| 2 | Agent obtains token (client credentials) | PASS 2026-12-16: scope `services-read` only, aud = MCP URL |
| 3 | FastMCP validates ThunderID token (iss, aud, sig, exp) | PASS 2026-12-16 (real token accepted, HTTP 200) |
| 4 | Agent with `services-read` calls allowed tool | PASS 2026-12-16 (4a, 4b) |
| 5 | Missing / invalid / wrong-audience token rejected (401) | PASS 2026-12-16 (5a-5d) |
| 6 | Token without `services-restart`: restart tool hidden and call refused | PASS 2026-12-16 |
| 7a | Ollama model makes a correct LangChain tool call | PASS (2026-12-11, qwen3.5:4b, 10.8 s, no restart call) |
| 7b | LangChain agent calls a protected MCP tool | PASS 2026-12-16 (qwen3.5:4b; only get_service_health offered; 1 call; answer correct) |

## Tests passed
- `poc/ollama_tools_check.py`: PASS on user laptop.
- `poc/agent_mcp_check.py`: PASS on user laptop 2026-12-16.
- `tests/test_mcp_auth.py` (mocked key, no ThunderID): 9 passed on user laptop 2026-12-16; runs in CI.
- `poc/mcp_access_check.py` (real ThunderID): 8/8 PASS on user laptop 2026-12-16.

## Blockers
Resolved: TLS trust (empty CA path in .env); ThunderID data was lost, OpsGuard MCP server/roles recreated (`invalid_target`).

## Next action
Laptop: `uv run pytest -q` (expect 41). Then ThunderID setup for OpsGuard API, real-token permission check.
