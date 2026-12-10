# Contributing

Thank you for your interest in OpsGuard AI.

1. Fork the repository and branch from `main` (short-lived branches only).
2. Copy `.env.example` to `.env`; never commit `.env` or any secret.
3. Run the tests before opening a pull request. Do not mark unrun tests as passed.
4. Use [Conventional Commits](https://www.conventionalcommits.org/), for example:
   - `feat(mcp): add protected service health tool`
   - `fix(auth): reject tokens with wrong audience`
   - `docs: update setup guide`
   - `test(agent): add denied restart test`
   - `chore(ci): pin action versions`
5. Keep pull requests small and describe how you tested them.

Security issues: see [SECURITY.md](SECURITY.md). By contributing you agree your work is licensed under Apache-2.0.
