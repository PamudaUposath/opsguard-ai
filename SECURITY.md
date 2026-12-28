# Security policy

OpsGuard AI is a competition demonstration project. It is **not production-ready** and does not claim complete protection against prompt injection.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's **Report a vulnerability** (private advisory) on this repository. Include steps to reproduce and the affected commit. We aim to respond within 7 days.

## Project security rules

- Never commit secrets, tokens, passwords, private keys or `.env` files. Use `.env.example` with placeholders.
- Tokens are verified server-side (issuer, audience, signature, expiry, scopes) on every protected request.
- TLS verification is never disabled; trust ThunderID's local certificate explicitly.
- Logs, metrics and tool output are treated as untrusted input to the AI model.
- Critical actions require server-enforced permissions and human approval, independent of model output.
- Approving and executing are separate powers. No identity holds both.

Threats, defences and known limits: [docs/threat-model.md](docs/threat-model.md).

## Supported versions

Only the latest commit on `main` is supported.
