# Setup

For a local demo on Windows 11 with PowerShell. OpsGuard is not production software.

Needs: Docker Desktop, [uv](https://docs.astral.sh/uv/), Node.js 24, [Ollama](https://ollama.com).

## 1. Install

```powershell
uv sync --locked
npm --prefix frontend ci
npm --prefix frontend run build
ollama pull qwen3.5:4b
Copy-Item .env.example .env        # only if you have no .env yet
uv run python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Put the last line's output in `.env` as `SERVICES_CONTROL_TOKEN`.

## 2. Start ThunderID and trust its certificate

```powershell
docker compose -f infra/thunderid/compose.yaml up -d
docker logs opsguard-thunderid-thunderid-setup-1
docker cp opsguard-thunderid-thunderid-1:/opt/thunderid/config/certs/server.cert thunderid.cert
```

The second command shows the console's `admin` password. It is shown once, on first setup: save it in a password manager. Later starts keep the data and print `setup: already set up, skipped`. Never run `docker compose down -v`: it deletes every user, role and agent.

## 3. Create the identities

```powershell
uv run python -m scripts.setup_identities
```

It asks for the `admin` password from step 2, then for new passwords for `ops-admin` and `ops-dev`. Input is hidden. It creates everything in the list below and writes the client IDs and agent secrets to `.env`. It is safe to run again: it keeps what exists and stops with a message if something differs.

To look at the result, open https://localhost:8090/console and sign in as `admin`. The browser warns about the self-signed certificate.

<details>
<summary>The same steps by hand in the console</summary>

Menu names may differ slightly from the wording here. Handles cannot be renamed, so copy them exactly.

1. **Two resource servers**

   | Name | Identifier | Permission handles |
   |---|---|---|
   | OpsGuard MCP | `http://localhost:8000/mcp` | `services-read` `logs-read` `incidents-read` `investigation-submit` `services-restart` |
   | OpsGuard API | `http://localhost:8001/api` | `services-read` `logs-read` `incidents-read` `investigation-run` `recovery-approve` `audit-read` `demo-control` |

2. **Two agents**, client credentials grant: `opsguard-investigator` and `opsguard-recovery`. Save each client ID and secret.
3. **Two users**: `ops-admin` and `ops-dev`.
4. **Four roles**

   | Role | Resource server | Permissions | Assign to |
   |---|---|---|---|
   | OpsGuard Administrator | API | all seven | `ops-admin` |
   | OpsGuard Developer | API | `services-read` `logs-read` `incidents-read` `investigation-run` | `ops-dev` |
   | OpsGuard Investigator Agent | MCP | `services-read` `logs-read` `incidents-read` `investigation-submit` | `opsguard-investigator` |
   | OpsGuard Recovery Agent | MCP | `services-restart` only | `opsguard-recovery` |

5. **One application**, "OpsGuard Dashboard": public browser app, authorization code with PKCE, no secret, redirect URI `http://localhost:8001/api/auth/callback`.

Then fill in `.env`: `INVESTIGATOR_CLIENT_ID`, `INVESTIGATOR_CLIENT_SECRET`, `RECOVERY_CLIENT_ID`, `RECOVERY_CLIENT_SECRET`, `DASHBOARD_CLIENT_ID`.

</details>

## 4. Start OpsGuard

```powershell
uv run python opsguard.py
```

Open http://localhost:8001. Use `localhost`, not `127.0.0.1`, or sign-in will fail. Press Ctrl+C to stop. Logs are in `logs/`.

With OpsGuard running, check the agent identities from a second terminal:

```powershell
uv run python -m integration.identity_check
```

To check the whole product, with both sign-ins, the real model and a real approval (needs Microsoft Edge):

```powershell
uv run --with playwright python -m integration.full_demo_check
```

## If something is wrong

| You see | Do this |
|---|---|
| `mcp, agents SKIPPED` or "Sign-in is not set up yet" | Finish step 3, fill in `.env`, restart OpsGuard |
| `ThunderID NOT READY` | Check Docker Desktop is running, then repeat the `docker cp` line in step 2 |
| `docker logs opsguard-thunderid-thunderid-db-init-1` says `DATABASE DAMAGED` | Do not delete anything. Back up the volumes, rename the `thunderid-db2` volume in `infra/thunderid/compose.yaml` to a new name, then repeat steps 2 and 3. The four agent values in `.env` are replaced |
| Sign-in fails once with "did not complete" | Try again. ThunderID's SQLite can refuse two sign-ins made at the same instant |
| `Ports already in use` | Stop the other program using that port |
| The first investigation is slow to start | The model is loading. `logs/investigator.log` says `ready` when it is done. Close other programs if memory is short |
| "The local AI model could not be reached" | Start Ollama and run `ollama pull qwen3.5:4b` |
