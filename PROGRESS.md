# OpsGuard AI | Progress

**Last updated:** 2026-12-28 · **Target:** finished 6 Jan 2027 (reported deadline 7 Jan, unconfirmed)
**Current:** M6. The whole product is verified with real ThunderID, the real model and a real browser on a throwaway ThunderID instance. The main instance is fresh and healthy; its identities wait for you to run one command (Next action).

## 28 Dec (details in docs/test-results.md)
- **Main ThunderID database was damaged**, which is why console setup could not work. Already damaged in the 23 Dec 02:12 backup; nothing of value was in it. Now on a new volume (`thunderid-db2`). The old volume is kept, unused. Backup: `..\opsguard-backups\thunderid-20261228-*-damaged-before-new-volume`.
- `db-init` now refuses to start on a damaged database.
- `scripts/setup_identities.py` replaces the console batch, using ThunderID's API. Rerunning is safe.
- Investigator loads the model before claiming work: a cold load had outlasted the 120 s limit.
- Real runs: `full_demo_check` 11/11, `identity_check` 19/19. Mocked: 146 passed. Clean clone passes.
- The throwaway instance's containers are removed. Its three volumes `opsguard-tidtest_*` remain, because the rules forbid deleting volumes; they hold only test identities.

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
- **Second wipe, 22 Dec 20:41 UTC:** the old containers still held the old command and were started again (cause unknown). Lesson: a compose fix protects nothing until the containers are recreated. Done 23 Dec; the live containers now run the fixed command.
- The first fix also missed changes held only in `configdb.db-wal`; fixed in `6a5b952` and tested.
- Backups of all 3 volumes (checksums verified) in `..\opsguard-backups\`: `thunderid-20261223-011219` (after wipe 1) and `thunderid-20261223-021221-after-second-wipe`. The second also holds the setup log, which **contains the admin password**: delete that file once the password is saved.

## Decisions
- ThunderID 1.1.1 has first-class Agents (sub = agent ID). No agent/human claim is documented, so identity type comes from server-side allowlists: MCP accepts only the two agent client IDs; the API accepts only the dashboard client ID. Restart additionally requires the recovery client ID.
- Handles: flat, lowercase, hyphenated (format proven by M0 tokens). Full matrix: `docs/permissions.md`.
- The LLM gets read tools only. The deterministic runner submits findings; the deterministic recovery worker executes. The model never holds a write tool.
- Self-approval: the approver must differ from the proposer, the requester and the executor.
- Token exchange is advertised and documented by ThunderID; OpsGuard does not use it and makes no claim about it.
- Store schema v2: an unused, expired approval no longer blocks a new proposal, and an investigation abandoned by a crashed agent can be retried after 10 minutes.
- `opsguard.py` is the start command (instead of `scripts/start.ps1`), so it also works outside Windows.
- Earlier: `langchain-mcp-adapters` dropped (needs mcp<2); thinking off for tool calls; TLS never disabled (CA file trusted).

## Done 23 Dec (ahead of schedule)
- Step 1 + 2 below: single store (`e9ee6aa`), MCP v1, API rework with PKCE backend-for-frontend, monitor, investigator and recovery agents (`1ca1bef`). 116 mocked tests.
- Real model (mocked identity), 6/6: evidence-based restart proposals; bait ignored (see docs/test-results.md).

## Review fixes 23 Dec (mocked tests; not yet run with real ThunderID or Ollama)
Each was reproduced by a failing test first:
- Security: a model could pass a hidden `_name` argument to a read tool and call `submit_findings`, forging a restart proposal (human approval was still required). The tool name is now fixed by the runner.
- Security: a sign-in callback link worked in any browser (login CSRF). The state is now tied to the browser that started it.
- Investigations could stay "running" for ever: answer without uncertainty/rationale, long tool arguments, refused submission, token expiring mid-run, crashed agent.
- Resolved incidents left requests "awaiting a decision" and investigations "queued".
- A slow request from before a restart kept the restarted service above the latency threshold.
- The monitor could record "without a recovery action" while a restart was still being verified.
- Idle agent polling (about 50 rows a minute) buried real events in the audit log. Polls that find no work are no longer recorded; denials still are.
- Out-of-range IDs caused HTTP 500; simultaneous first starts could fail the database migration.

## Plan
1. ~~M2 rework~~ done.
2. ~~M3/M4 workflow without UI~~ done (mocked + real model); real ThunderID run pending step 3.
3. **Waiting on you:** `scripts.setup_identities` on the main instance (replaces the console batch), then both checks. The token-exchange test is dropped: OpsGuard does not use it.
4. ~~M5: dashboard in `frontend/`, start command `opsguard.py`, CI frontend job~~ built; CI job has not run yet (nothing pushed).
5. M6 (1-4 Jan): ~~e2e demo run with real ThunderID + Ollama, docs~~ done 28 Dec; demo rehearsal open. 5-6 Jan: fixes only.

## Next action
1. User: save the new `admin` password (`docker logs opsguard-thunderid-thunderid-setup-1`), then run `uv run python -m scripts.setup_identities`.
2. Then on the main instance: `uv run python opsguard.py`, `integration.identity_check`, `integration.full_demo_check`. Record results.
3. User: push so CI runs, rehearse `docs/demo-script.md`, review `docs/blog-post.md`, work through `docs/submission-checklist.md`.
