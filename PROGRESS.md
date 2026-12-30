# Progress

The full workflow runs on the main ThunderID instance with real sign-ins, real agent identities and the real local model.

## Status

| Area | State | Evidence |
|---|---|---|
| Simulated services and failure detection | Done | `services.smoke` 7/7 for each failure type |
| API, roles and storage | Done | mocked tests; `integration.full_demo_check` |
| Investigator agent | Done | `integration.real_model_check` 6/6 |
| Approval, recovery and audit | Done | `integration.identity_check` 19/19 |
| Dashboard and start command | Done | `integration.ui_check` 11/11 |
| Continuous integration | Done | all three jobs passed |
| Real ThunderID identities, main instance | Done | `identity_check` 19/19, `full_demo_check` 11/11 |
| Documentation | Done | `docs/` |

Full results, including what was not checked: [docs/test-results.md](docs/test-results.md).

## Open points

- The recovery agent logged one `ReadError` after a completed restart. The cause is not known.
- `opsguard.py` has not been checked starting ThunderID and Ollama itself. They were already running in the recorded runs.

## Design decisions

- **Identity type comes from server-side allowlists.** ThunderID 1.1.1 documents no claim that separates agents from people. The MCP server accepts only the two agent client IDs, and the API accepts only the dashboard client ID.
- **The model gets read tools only.** Ordinary code submits its findings, and a recovery agent without a model runs the restart.
- **No self-approval.** The approver must differ from the proposer, the requester and the executor.
- **No token exchange.** ThunderID documents it, but OpsGuard does not use it.
- **Expired approvals and abandoned work do not block an incident.** A new proposal can replace an unused, expired approval. An investigation left by a crashed agent can be retried after 10 minutes.
- **One start command, `opsguard.py`,** written in Python rather than PowerShell.
- **TLS verification stays on.** ThunderID's local certificate is trusted explicitly.

## Problems found and fixed

**ThunderID data loss.** The upstream `db-init` step copied a fresh database over the existing one on every `docker compose up`, which removed all users, roles and agents. It happened twice, because the old containers were started again with the old command. The step now leaves an existing database alone, and the containers were recreated.

**Damaged ThunderID database.** The server started on a damaged file, and nobody could sign in to the console. `db-init` now refuses to start on a damaged database. The instance moved to a new volume, and `scripts/setup_identities.py` recreates the identities.

**Security review.** Each problem was reproduced with a failing test before it was fixed:

- A hidden argument in a read tool call could reach `submit_findings` and forge a restart proposal. Human approval was still required. The program around the model now fixes the tool name.
- A sign-in callback link worked in any browser (login CSRF). It is now tied to the browser that started the sign-in.

**Reliability.**

- Investigations could stay "running" for ever after an incomplete answer, an expired token or a crash.
- Resolved incidents left requests and investigations open.
- A slow request from before a restart could keep the restarted service above the latency threshold.
- Idle agent polling buried real events in the audit log.
- Out-of-range IDs caused HTTP 500, and simultaneous first starts could fail the database migration.
- The first investigation timed out while the model was loading. The agent now loads the model before it takes work.
