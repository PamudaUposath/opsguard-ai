# OpsGuard AI | Progress

**Last updated:** 2026-12-23 · **Target:** finished 6 Jan 2027 (reported deadline 7 Jan, unconfirmed)
**Current:** M2 rework (single DB layer, new identity model), then M3/M4 workflow without UI.

## Assessment 2026-12-23 (verified on this laptop unless marked)
| Milestone | State | Evidence |
|---|---|---|
| M0 identity feasibility | Done 16 Dec, **must re-verify** | 8/8 checks passed 16 Dec. ThunderID data wiped 22 Dec (see below): agent token now `invalid_client` |
| M1 services, detector, smoke | Done | `services.smoke` 7/7 in http500, latency, pressure (23 Dec) |
| M2 API auth, roles, persistence | Partly | API + audit built and mock-tested; two SQLite layers (`backend/db.py`, `db/store.py`); role model predates the 4-identity split; never run with real tokens |
| M3 investigator agent | Missing | only the M0 PoC (`poc/agent_mcp_check.py`) |
| M4 approval, recovery, audit | Missing | |
| M5 dashboard, compose, CI | Missing | CI runs mocked pytest only |
| M6 security, docs, clean clone | Missing | |
- `uv run pytest -q`: 44 passed (23 Dec). Git: `main` level with `origin/main`, clean.
- Secret scan, all 54 blobs in history: 0 hits (pattern scan, values never printed).

## ThunderID data incident (verified 23 Dec on throwaway volumes)
- Upstream `thunderid-db-init` ran `cp` on every `compose up` and overwrote the identity DB; `setup.sh` re-ran and regenerated the admin password. The 22 Dec 19:29 UTC start wiped the apps, roles and users created 16 Dec.
- Fresh volumes: Docker copy-up fills the volume before db-init, so "is it empty" is not a reliable test.
- Fix (`infra/thunderid/compose.yaml`): never copy over data; run setup only while `configdb.db` is byte-identical to the image's. Tested: fresh volume set up once and served; second `up` byte-identical and setup skipped; copy of the real DB byte-identical and setup skipped.
- Backup of all 3 real volumes (checksums verified): `..\opsguard-backups\thunderid-20261223-011219\`.

## Decisions
- ThunderID 1.1.1 has first-class Agents (sub = agent ID). No agent/human claim is documented, so identity type comes from server-side allowlists: MCP accepts only the two agent client IDs; the API accepts only the dashboard client ID. Restart additionally requires the recovery client ID.
- Handles: flat, lowercase, hyphenated (format proven by M0 tokens). Full matrix: `docs/permissions.md`.
- The LLM gets read tools only. The deterministic runner submits findings; the deterministic recovery worker executes. The model never holds a write tool.
- Self-approval: the approver must differ from the proposer, the requester and the executor.
- Token exchange is advertised and documented; delegation will be tested, not claimed, until verified.
- Earlier: `langchain-mcp-adapters` dropped (needs mcp<2); thinking off for tool calls; TLS never disabled (CA file trusted).

## Done 23 Dec (ahead of schedule)
- Step 1 + 2 below: single store (`e9ee6aa`), MCP v1, API rework with PKCE backend-for-frontend, monitor, investigator and recovery agents (`1ca1bef`). 116 mocked tests.
- Real model (mocked identity), 6/6: evidence-based restart proposals; bait ignored (see docs/test-results.md).

## Plan
1. ~~M2 rework~~ done.
2. ~~M3/M4 workflow without UI~~ done (mocked + real model); real ThunderID run pending step 3.
3. **Waiting on you:** ThunderID console batch (in chat, 23 Dec), then `uv run python -m integration.identity_check`, then a dashboard sign-in for both humans, then the token-exchange test.
4. M5 (28-31 Dec, can start now): React dashboard in `frontend/`, `scripts/start.ps1` one-command start, CI frontend job.
5. M6 (1-4 Jan): e2e demo run with real ThunderID + Ollama, clean clone, docs, demo rehearsal. 5-6 Jan: fixes only.

## Next action
If the console batch is done: run `integration.identity_check`, fix anything it finds, record results. Otherwise: start M5 (scaffold `frontend/` with Vite React TS + Tailwind; pages per build instructions section 6).
