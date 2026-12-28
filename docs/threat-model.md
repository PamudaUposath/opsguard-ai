# Threat model

Scope: a local demonstration on one laptop. Not a claim of production readiness or of complete protection against prompt injection.

Protected: the power to restart a service, the approval decision, the audit log, tokens and secrets.
Not trusted: model output, log text, tool results, the browser, and any token until it is verified.

| Threat | Defence | Checked by |
|---|---|---|
| A log line tells the model to restart a service | The model is offered read tools only. The investigator identity cannot restart, whatever the model says | `test_mcp_server.py`, `test_agents.py`; real token: `identity_check` 11, `full_demo_check` |
| The model redirects a read tool to a write tool | The runner fixes the tool name | `test_agents.py`, `test_mcp_server.py` |
| An agent approves its own proposal | The API accepts humans only; the approver must differ from proposer, requester and executor | `test_db.py`, `test_backend.py` |
| A developer approves | `recovery-approve` scope, checked on the server | `full_demo_check` (403) |
| An approval is replayed, expired or pointed at another service | Single use, expiry, bound to incident + service + action, atomic consumption | `test_db.py`; `identity_check` 13 and 15; `full_demo_check` (409) |
| A forged, altered or wrong-audience token | Signature, issuer, audience and expiry verified on every request | `identity_check` 8 |
| Login CSRF or a forged write from another site | Sign-in state tied to the browser, SameSite cookie, required header on writes | `test_backend.py` |
| Someone edits the audit log through the application | Database triggers refuse update and delete | `test_db.py` |
| Setup finds a role wider than documented | The setup script stops instead of accepting it | `test_setup_identities.py` |

## Known limits

- **The laptop's owner can do anything.** Someone with access to the files can read `.env`, replace the database or change the code. The audit triggers do not stop them.
- **A model can be persuaded to give a wrong answer.** A human can then approve a needless restart. The dashboard shows the evidence to make that less likely.
- In our runs the real model never tried a forbidden tool, so those runs do not prove the guard. The separate tests with the investigator's own token do.
- Traffic between OpsGuard's own parts is plain HTTP on 127.0.0.1. ThunderID uses TLS with a self-signed certificate that is trusted explicitly.
- Sessions are in memory. Signing out ends the OpsGuard session, not the ThunderID one, and a role change takes effect when the token expires (at most 1 hour).
- There is no rate limiting.
