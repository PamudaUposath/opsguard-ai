# Identities, roles, permissions and tools

Approving and executing are separate powers. No identity holds both. Every check below is enforced on the server (`security/identity.py`, `mcp_server/server.py` `TOOL_POLICY`, `backend/auth.py`), never only in the UI or the model prompt.

## Identities

| Identity | ThunderID entity | Grant | Audience it may use | Read | Approve / reject | Execute restart |
|---|---|---|---|---|---|---|
| Administrator (`ops-admin`) | User, role *OpsGuard Administrator* | authorization code + PKCE through the dashboard app | OpsGuard API | yes | **yes** | no |
| Developer (`ops-dev`) | User, role *OpsGuard Developer* | authorization code + PKCE through the dashboard app | OpsGuard API | yes | no | no |
| `opsguard-investigator` | Agent, role *OpsGuard Investigator Agent* | client credentials | OpsGuard MCP | yes | no | no |
| `opsguard-recovery` | Agent, role *OpsGuard Recovery Agent* | client credentials | OpsGuard MCP | approved-request list only | no | **yes, with a valid approval** |

## Resource servers and permission handles

Handles are flat, lowercase and hyphenated: the same format ThunderID 1.1.1 accepted for `services-read` in M0. Handles cannot be renamed.

| Resource server | Identifier (token `aud`) | Handles |
|---|---|---|
| OpsGuard MCP | `http://localhost:8000/mcp` | `services-read`, `logs-read`, `incidents-read`, `investigation-submit`, `services-restart` |
| OpsGuard API | `http://localhost:8001/api` | `services-read`, `logs-read`, `incidents-read`, `investigation-run`, `recovery-approve`, `audit-read`, `demo-control` |

## Roles

| Role | Resource server | Permissions | Assigned to |
|---|---|---|---|
| OpsGuard Administrator | API | all 7 API handles | user `ops-admin` |
| OpsGuard Developer | API | `services-read`, `logs-read`, `incidents-read`, `investigation-run` | user `ops-dev` |
| OpsGuard Investigator Agent | MCP | `services-read`, `logs-read`, `incidents-read`, `investigation-submit` | agent `opsguard-investigator` |
| OpsGuard Recovery Agent | MCP | `services-restart` | agent `opsguard-recovery` |

No human role holds `services-restart` (it exists only on the MCP resource server). In M0 the administrator held it; that was removed (tested by `test_no_human_role_holds_restart`).

## How identity type is decided

ThunderID 1.1 documents no claim that says "agent" or "human". So OpsGuard uses an explicit server-side allowlist (`.env`):

| Surface | Accepted tokens | Refusal reasons |
|---|---|---|
| MCP server | `grant_type` = `client_credentials` **and** `client_id` = `INVESTIGATOR_CLIENT_ID` (kind *investigator*) or `RECOVERY_CLIENT_ID` (kind *recovery*) | `not_an_agent_token`, `agent_not_allowlisted` |
| OpsGuard API | `client_id` in `DASHBOARD_CLIENT_ID`, not `client_credentials`, subject and client not an agent | `client_not_allowlisted`, `not_a_human_token` |
| Both | `exp`, `sub` and `client_id` present (FastMCP's JWTVerifier accepts a token without `exp` and falls back from `client_id` to `sub`); no `act` claim | `missing_exp`, `missing_subject`, `missing_client_id`, `delegated_token_not_accepted` |

Signature (JWKS), issuer, audience and expiry are verified first by FastMCP's `JWTVerifier` (401 `invalid_token`).

## MCP tool matrix (`TOOL_POLICY`)

| Tool | Scope | Allowed kind | Offered to the model | Side effect |
|---|---|---|---|---|
| `get_service_health` | `services-read` | investigator | yes | none |
| `get_service_metrics` | `services-read` | investigator | yes | none |
| `get_service_logs` (≤ 50 lines, ≤ 300 chars each) | `logs-read` | investigator | yes | none |
| `get_incident` | `incidents-read` | investigator | yes | none |
| `claim_investigation` | `investigation-submit` | investigator | no (runner) | marks one queued investigation running |
| `submit_findings` | `investigation-submit` | investigator | no (runner) | stores the report; `restart` opens a **pending** request bound to the incident's service |
| `list_approved_recoveries` | `services-restart` | recovery | n/a (no model) | none |
| `execute_restart` | `services-restart` | recovery | n/a | consumes one approval atomically, restarts the simulated service, verifies health |

A tool missing from `TOOL_POLICY` is denied (`tool_not_in_policy`). `list_tools` returns only the tools an identity may call. No tool runs commands, reaches the host or the Docker socket, or deletes data; the only recovery action that exists is `restart`.

## API endpoint matrix

| Endpoint | Scope | Administrator | Developer |
|---|---|---|---|
| `GET /api/services`, `/metrics`, `/history` | `services-read` | yes | yes |
| `GET /api/services/{name}/logs` | `logs-read` | yes | yes |
| `GET /api/incidents`, `/api/incidents/{id}`, `/api/investigations`, `/api/approvals` | `incidents-read` | yes | yes (incident audit hidden) |
| `POST /api/incidents/{id}/investigate` | `investigation-run` | yes | yes |
| `POST /api/approvals/{id}/decision` | `recovery-approve` | yes | **403** |
| `GET /api/audit` | `audit-read` | yes | **403** |
| `POST /api/demo/failure`, `/reset`, `/malicious-log` | `demo-control` | yes | **403** |
| `GET /api/me`, `/api/system`, `POST /api/auth/logout` | any valid human | yes | yes |

## Approval rules (`db/store.py`)

- A request is bound to one incident, service and action. The approver sends all three; any difference is refused (`request_mismatch`).
- The approver must not be the proposer, the requester (who queued the investigation) or an agent (`self_approval`).
- Approval expires after `APPROVAL_TTL_SECONDS` (default 300) and works once. `execute_restart` consumes it with a single conditional `UPDATE ... RETURNING` (atomic across processes): `approval_already_used`, `approval_expired`, `approval_rejected`, `approval_not_granted`, `approval_mismatch`, `executor_is_approver_or_proposer`, `incident_not_open`.
- Resolving an incident closes its undecided or unused requests (shown as expired) and its queued investigations.
- Eight simultaneous attempts produce exactly one restart (`test_concurrent_consumption_yields_exactly_one_success`).

## Audit

Append-only table (SQLite triggers refuse `UPDATE` and `DELETE`). Each row: time, correlation ID, actor, identity type, action, target, incident, allow/deny, reason. Never tokens. Every denial is recorded. Allowed **reads** that the dashboard polls (service list, metrics, incidents, approvals, `me`) are not recorded, so the log stays readable; every allowed state change is, and so is every MCP tool call except an idle agent's poll that finds no work (`claim_investigation`, `list_approved_recoveries`).

## Delegation (user-to-agent)

ThunderID advertises and documents RFC 8693 token exchange (`act` claim, scopes intersected). OpsGuard does **not** use delegation: agents act under their own identities and humans approve through the API. Tokens carrying `act` are refused on both surfaces. Whether ThunderID 1.1.1 intersects scopes as documented: **not verified**, and no OpsGuard feature depends on it.
