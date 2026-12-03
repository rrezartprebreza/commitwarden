# leakhound

Catch secrets before they're committed. No config, no network, no telemetry.

    pipx install .

    leakhound --staged      # what's about to be committed (default; what the pre-commit hook runs)
    leakhound --all         # tracked and untracked files, minus .gitignore'd ones
    leakhound --history     # every line ever added, on every branch, with its commit

Exit 0 clean, 1 findings, 2 error (not a git repo, unreadable baseline, git missing).

    app.py:3  aws-access-key-id  AKIAI…PLE  [1a5d44a2dca1]
    app.py:9  github-pat  ghp_x7…Ky3  [9d6060e21ef8]  (commit 4f2c9e1a0b)

Secrets are never printed in full: at most a short prefix and suffix, never more than
half the value. The `[fingerprint]` is a short SHA-256 of the secret.

## What it finds

- Provider keys: AWS, GitHub (classic and fine-grained), GitLab, Slack (tokens and
  webhooks), Stripe secret/restricted keys, Google API, SendGrid, Twilio, npm, PyPI,
  OpenAI (including `sk-proj-…`), Anthropic, JWTs, private key blocks.
- Passwords in connection URLs (`postgres://user:pass@host`) and `Bearer` tokens.
- Random-looking values assigned to secret-sounding names in any common syntax:
  `STRIPE_SECRET_KEY=…`, `"api_key": "…"`, `db_password: …`, `apiKey := …`.

It skips values that are clearly not secrets: placeholders (`your_api_key_here`, `<token>`,
`${DB_PASSWORD}`), code references (`process.env.TOKEN`, `settings.SECRET_KEY`), and Stripe
`pk_` keys, which are public by design. `--no-entropy` turns off the rules that guess
from randomness (generic assignments, bearer tokens) and keeps the exact provider formats.

Binary files, lockfiles, minified assets, images and dependency folders (`node_modules`,
`vendor`, `.venv`, …) are skipped. Symlinks are not followed.

## Suppressing false positives

Inline:

    STRIPE_KEY=sk_test_...  # leakhound:allow

By path, in `.leakhoundignore` (gitignore-style: `*.ext` matches anywhere, `a/b` and `/a`
are rooted, `dir/` matches a directory, `!pattern` re-includes, the last match wins):

    fixtures/*
    *.example
    !fixtures/real-config.yml

By fingerprint, in a baseline you commit. `--json` output works as a baseline as is, or
keep just `{"fingerprints": ["1a5d44a2dca1", ...]}`:

    leakhound --all --json > baseline.json
    leakhound --all --baseline baseline.json

New secrets still fail; a missing or malformed baseline is an error, never a silent pass.

## pre-commit

    pipx install pre-commit
    pre-commit install

## Development

    python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
    .venv/bin/pytest
    .venv/bin/leakhound --all     # the repo scans itself clean
