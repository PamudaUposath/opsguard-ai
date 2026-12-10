# OpsGuard AI | Progress

**Milestone:** M0 (environment and identity feasibility), in progress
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

## Decisions
- Dropped `langchain-mcp-adapters` 0.3.2: needs mcp<2, conflicts with fastmcp 4.2.8. MCP tools are wrapped for LangChain via the FastMCP client instead.
- Ollama on host; thinking disabled for tool selection (`reasoning=False`).
- ThunderID port bound to 127.0.0.1 only. TLS verification never disabled.

## Files changed (batches 2-4)
pyproject.toml, uv.lock, .python-version, .env.example, .gitignore, infra/thunderid/compose.yaml, poc/*.py, mcp_server/, tests/test_mcp_auth.py, ci.yml

## M0 pass/fail checks
| # | Check | Status |
|---|-------|--------|
| 1 | Human signs in to ThunderID (OIDC code + PKCE) | pending |
| 2 | Agent obtains token (client credentials) | partial: token issued, iss/aud correct; scope was null, role fix applied, re-run pending |
| 3 | FastMCP validates ThunderID token (iss, aud, sig, exp) | pending |
| 4 | Agent with `services-read` calls allowed tool | pending |
| 5 | Missing / invalid / wrong-audience token rejected (401) | pending |
| 6 | Token without `services-restart`: restart tool hidden and call refused | pending |
| 7a | Ollama model makes a correct LangChain tool call | PASS (2026-12-11, qwen3.5:4b, 10.8 s, no restart call) |
| 7b | LangChain agent calls a protected MCP tool | pending |

## Tests passed
- `poc/ollama_tools_check.py`: PASS on user laptop.
- `tests/test_mcp_auth.py` (mocked RSA key, no ThunderID): 8 passed in Claude sandbox; runs in CI.

## Blockers
None known. Resolved: TLS trust (`THUNDERID_CA_CERT` was empty in .env).

## Next action
Re-run `poc/agent_token_check.py`; start `mcp_server.poc_server`; run `poc/mcp_access_check.py`.
