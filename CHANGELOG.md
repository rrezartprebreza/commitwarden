# Changelog

## 0.1.0 (2026-12-03)

First release.

- Three scan modes: `--staged` (default, for pre-commit), `--all` (worktree) and
  `--history` (every added line on every ref, with its commit).
- 17 provider rules (AWS, GitHub, GitLab, Slack, Stripe, Google, SendGrid, Twilio, npm,
  PyPI, OpenAI, Anthropic, JWT, private keys) and 3 heuristic rules (passwords in URLs,
  bearer tokens, generic secret assignments) with entropy and placeholder filtering.
- Secrets are never printed in full; findings carry a stable SHA-256 fingerprint.
- Suppression by inline `commitwarden:allow`, `.commitwardenignore` (gitignore syntax,
  including `!` negation) and fingerprint baselines.
- Text and `--json` output, exit codes 0 / 1 / 2, deterministic ordering.
- pre-commit hook. No runtime dependencies, no network access.
