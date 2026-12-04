# Changelog

## 0.1.1 (2026-12-04)

- Published on PyPI: `pipx install commitwarden`. Releases are uploaded by CI with
  trusted publishing.
- The source distribution now includes the full test suite and the changelog.
- Fixed: the `generic-assignment` and `db-url-with-password` rules backtracked quadratically
  on long runs of identifier characters (a 20,000-character line took up to 0.8 s). Every
  rule now scans in linear time, with a regression test.
- Docs: animated demo, `SECURITY.md`, `CONTRIBUTING.md`, issue and pull request templates.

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
