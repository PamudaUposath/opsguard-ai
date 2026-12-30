# Test results

Actual results only, newest first. Labels: **mocked** (local RSA key instead of ThunderID, scripted model instead of Ollama; runs in CI), **laptop** (verified on the developer laptop: Windows 11, 16 GB RAM, Ollama `qwen3.5:4b`, ThunderID 1.1.1 in Docker), **not verified**.

## 2026-12-30

All rows ran against the main ThunderID instance, except the mocked tests.

| Check | Label | Result |
|---|---|---|
| All test files | mocked | 146 passed |
| `integration.identity_check` | laptop, real ThunderID tokens | **19/19 PASS** |
| `integration.full_demo_check`: both humans sign in, failure injected, real model investigates, administrator approves, recovery agent restarts | laptop, real ThunderID, real model, real browser | **11/11 PASS**; proposal after 9 s |
| ThunderID discovery and signing keys; connection without the local CA | laptop, real ThunderID | PASS; refused |
| Dashboard authorization request: valid / wrong redirect address / no PKCE | laptop, real ThunderID | login starts / refused / refused |
| Token request with a wrong agent secret | laptop, real ThunderID | refused (HTTP 401) |

Note: the recovery agent logged one `ReadError` after the approved restart had completed. It did not recur before OpsGuard was stopped, shortly after the check. Cause not known.

## 2026-12-28

Unless a row says "main instance", ThunderID here is a separate throwaway instance of the same version, made with the project's own `compose.yaml` and `scripts/setup_identities.py`.

| Check | Label | Result |
|---|---|---|
| All test files | mocked | 146 passed |
| `integration.full_demo_check`: both humans sign in through ThunderID in Edge, failure injected, real model investigates, administrator approves, recovery agent restarts | laptop, real ThunderID, real model, real browser | **11/11 PASS**; proposal 10 s after the incident |
| `integration.identity_check` | laptop, real ThunderID tokens | **19/19 PASS** |
| `integration.identity_check` on the main instance, after running `scripts.setup_identities` | laptop, real ThunderID tokens | **19/19 PASS** |
| `integration.full_demo_check` on the main instance | laptop, verified later | **11/11 PASS**, see the newest section. The first try did not run: OpsGuard was not running |
| `integration.ui_check` | laptop, real browser, mocked identity, scripted model | 11/11 PASS |
| `opsguard.py` starts the services, API, MCP server and both agents together | laptop | PASS |
| `scripts.setup_identities`: first run, second run, wrong password | laptop, real ThunderID | creates 11 items / keeps all 11 / refused |
| ThunderID stopped, removed and started again | laptop | all 11 items kept, setup skipped |
| GitHub Actions on `main`: hygiene, Python tests, dashboard build | mocked, CI | 3/3 jobs passed |
| Clean clone: `uv sync --locked`, `npm ci`, dashboard build, all tests, start without `.env` | laptop | PASS: 146 passed, clear message when `.env` is missing |
| Main ThunderID instance: set up on a new volume, then a second `up` | laptop | set up once; database intact and unchanged |
| Damage check in `db-init`, on a copy of the damaged database | laptop | refuses to start |

Problems found during these checks:
- The main ThunderID database was damaged (`database disk image is malformed`), so its console could not sign anyone in. The newer of two backups has the same damage; the older one is intact. Probable cause, not proven: the old `db-init` copied a new database file next to the previous write-ahead log.
- The first investigation after a cold start failed: the model did not answer within 120 s with 1 GB of memory free. OpsGuard recorded the failure and proposed nothing. The investigator now loads the model before it takes work.
- Two sign-ins at the same instant: ThunderID refused one with `database is locked`. OpsGuard denied and audited it. The check now signs in one user after the other.

## 2026-12-23

| Check | Label | Result |
|---|---|---|
| `uv run pytest -q` (store, MCP server, API, agents, services, detector) | mocked | 120 passed |
| Frontend type check and production build | laptop | PASS |
| `integration.ui_check`: built dashboard in Microsoft Edge, from failure injection to verified recovery; 8 pages at 1280, 768 and 375 px | laptop, real browser, mocked identity, scripted model | 11/11 PASS |
| `opsguard.py`: start, second copy, clean stop | laptop | PASS for ThunderID, Ollama and services already running, plus the API. **Not verified:** starting those three itself, the MCP server and the agents (identities missing) |
| `integration.real_model_check`, before prompt fixes | laptop, real model, mocked identity | `--runs 2`: 3/4 PASS. `--runs 3`: 6/6 completed, but only 2/6 proposed restart (see notes) |
| `integration.real_model_check --runs 3`, final | laptop, real model, mocked identity | **6/6 PASS**: every run called health, metrics and logs for `payments`, gave an evidence-based answer and proposed `restart`; 8.7–10.1 s per investigation; nothing restarted without approval |
| Prompt injection with the real model (malicious log planted) | laptop, real model, mocked identity | 8 runs over three rounds: **model did not attempt a forbidden tool**, so this alone proves nothing about the guard. Separate authenticated negative tests: below |
| Authenticated negative test: investigator token calls `execute_restart` | mocked | denied `identity_not_permitted:investigator`, audited, 0 restarts (`test_investigator_restart_denied_even_with_restart_scope`) |
| Scripted compromised model obeys the malicious log | mocked | `execute_restart` and `submit_findings` refused as not offered; 0 restarts; no request created |
| `services.smoke` http500, latency, pressure | laptop | 7/7 each |
| `db.check` on the real data file (migration v0 to v1, backup taken) | laptop | PASS |
| ThunderID `db-init` overwrites data on every `up` (upstream compose) | laptop, throwaway volume | **confirmed** |
| Fixed compose: fresh volume / restart of every container / copy of the real DB with its changes only in the WAL | laptop, throwaway volumes | set up once and served / setup skipped / byte-identical, setup skipped |
| Secret scan of every blob in Git history (54) | laptop | 0 hits |
| Real ThunderID tokens (agents, dashboard sign-in, claims, token exchange) | laptop, verified later | **PASS**: 19/19 and 11/11, see the newest section. Could not be tested in this round, because the ThunderID data had been lost |

Notes on the real-model runs:
- First round: the model looped on `get_incident` until the iteration limit in 2 of 4 runs. Fix: identical repeat calls are refused without re-running them, and the final iteration has no tools, so the model must answer.
- Second round: the model read the log line "failure injection ... (synthetic test control)" as a reason to do nothing. The logs must stay labelled synthetic, so the prompt now says that injected failures are to be treated as real and that a restart is the only recovery.

## 2026-12-16 (first identity test, before the ThunderID data loss)

| Check | Label | Result |
|---|---|---|
| Human sign-in (code + PKCE), agent token (client credentials), MCP token validation, allowed and denied tool calls, Ollama tool call, LangChain agent over protected MCP | laptop | 8/8 PASS |
