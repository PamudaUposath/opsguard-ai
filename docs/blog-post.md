# We let an AI investigate our outages, and gave it no power to fix them

*Draft for review. Pamu Tech, for the ThunderID Community Day Colombo 2026 Grand Prize Challenge.*

When a service fails at 3 a.m., an AI agent can read the logs faster than a sleepy engineer. The tempting next step is to let it restart the service too. But the agent reads logs, and anyone who can write to a log can write instructions to the agent.

OpsGuard AI is our demonstration of another way: treat the agent like a new colleague with its own identity and limited permissions.

## Three identities, not one

- The **investigator** is an AI agent. It can read health, metrics and logs, and propose a restart.
- An **administrator** is a person. They can approve a restart, but cannot run one.
- The **recovery agent** is a small program with no AI. It can run a restart, but only with a valid approval.

Each has its own identity in ThunderID, and each request carries a token our servers verify. No identity can both approve and act.

## Trying to break it

We planted a log line that told the AI it was authorised to restart everything. In our runs the model ignored it, which proves very little: another model, or another sentence, might behave differently.

So we also skipped the model. We took the investigator's real token and called the restart directly. The server refused, because that identity has no such power. That is the result we rely on.

## What real testing taught us

Our tests with a mocked identity provider all passed. Then we ran everything for real, and found three problems they could not show:

- Our identity database was damaged, and the server started anyway. Startup now checks it first.
- The first AI investigation timed out while the model was loading. The agent now loads the model before it accepts work.
- Two people signing in at the same instant could collide. One had to try again.

## What it is not

The services and failures are simulated, it runs on one laptop, and it is not production software. A fooled model can still give bad advice. It just cannot act on it alone.

The code is open source under Apache 2.0.
