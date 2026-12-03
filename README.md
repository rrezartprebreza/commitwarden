# commitwarden

[![CI](https://github.com/rrezartprebreza/commitwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/rrezartprebreza/commitwarden/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/rrezartprebreza/commitwarden)](https://github.com/rrezartprebreza/commitwarden/releases)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)](https://github.com/rrezartprebreza/commitwarden/blob/main/pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/rrezartprebreza/commitwarden/blob/main/LICENSE)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)](https://github.com/rrezartprebreza/commitwarden/blob/main/pyproject.toml)

**Catch secrets before they're committed.** A small, local secret scanner for git
repositories: no config to write, no network calls, no telemetry, pure Python with no
runtime dependencies.

```console
$ git add settings.py .env
$ commitwarden
.env:1  generic-assignment  x9K…4w  [43b6bd32f7d6]
settings.py:3  db-url-with-password  Hun…s9  [1718457635e3]
settings.py:4  aws-access-key-id  AKIAI…PLE  [1a5d44a2dca1]

3 secret(s) found.
```

## Why

Credentials end up in git history all the time, and once pushed they have to be treated as
leaked: rotating them is the only real fix. Many scanners are large binaries, need
configuration, or send data to a service, so developers turn them off. commitwarden aims to be
the one you leave on: it works with zero setup, has no dependencies beyond Python and git,
and never touches the network.

It is a first line of defence on your machine. It does not replace server-side scanning
(such as GitHub secret scanning) or a secrets manager, and it does not rewrite history.

## Contents

- [Install](#install)
- [Usage](#usage)
- [Output](#output)
- [What it detects](#what-it-detects)
- [What it skips](#what-it-skips)
- [Suppressing false positives](#suppressing-false-positives)
- [Use as a pre-commit hook](#use-as-a-pre-commit-hook)
- [Use in CI](#use-in-ci)
- [How it works](#how-it-works)
- [Limitations](#limitations)
- [Development](#development)

## Install

Requires Python 3.10+ and git.

```bash
pipx install git+https://github.com/rrezartprebreza/commitwarden@v0.1.0
```

Or into the current environment:

```bash
pip install git+https://github.com/rrezartprebreza/commitwarden@v0.1.0
```

## Usage

Run it anywhere inside a git repository. It always scans from the repository root.

| Command | Scans |
|---|---|
| `commitwarden` or `commitwarden --staged` | The staged version of every added, copied, modified or renamed file: exactly what the next commit will contain. Unstaged edits are ignored. |
| `commitwarden --all` | Every tracked file plus untracked files that are not `.gitignore`d, as they are on disk. |
| `commitwarden --history` | Every line ever added in every commit on every branch and tag, including secrets that were later deleted. Each finding names its commit. |

### Options

| Option | Effect |
|---|---|
| `--json` | Print findings as JSON (see [Output](#output)). |
| `--baseline PATH` | Ignore findings whose fingerprint is in this file (see [Baseline](#by-fingerprint-baseline)). |
| `--no-entropy` | Turn off the rules that guess from randomness (generic assignments, bearer tokens); keep the exact provider formats. |
| `--max-commits N` | With `--history`, only look at the newest `N` commits. |
| `-q`, `--quiet` | Print nothing; rely on the exit code. |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | No secrets found. |
| `1` | At least one secret found. |
| `2` | Could not scan: not a git repository, git not installed, unreadable or malformed baseline, invalid option. |

Because errors exit `2` rather than `0`, a broken setup never looks like a clean scan.

## Output

One line per finding on stdout, then a summary on stderr:

```text
path:line  rule  redacted-secret  [fingerprint]  (commit …, with --history only)
```

```console
$ commitwarden --history
.env:1  generic-assignment  x9K…4w  [43b6bd32f7d6]  (commit 9c513ab67a)
deploy.py:1  github-pat  ghp_x7…R8tY  [c3577d3c4374]  (commit 7d3e2bc448)
settings.py:3  db-url-with-password  Hun…s9  [1718457635e3]  (commit 9c513ab67a)
settings.py:4  aws-access-key-id  AKIAI…PLE  [1a5d44a2dca1]  (commit 9c513ab67a)

4 secret(s) found.
```

Here `deploy.py` was deleted in a later commit, so `--all` no longer sees it, but the token
is still in history and still needs rotating.

**Secrets are never printed in full.** Values under 12 characters show only their first 2;
longer ones show a short prefix and suffix, never more than half the value. The fingerprint
is the first 12 hex characters of the secret's SHA-256, so the same secret has the same
fingerprint in every file, commit and machine.

With `--json`:

```json
[
  {
    "path": "settings.py",
    "line": 4,
    "rule": "aws-access-key-id",
    "secret": "AKIAI…PLE",
    "fingerprint": "1a5d44a2dca1"
  }
]
```

`--history` adds a `"commit"` field with the full SHA. Findings are sorted by path, line and
rule, so the same repository always gives the same output.

## What it detects

Exact provider formats:

| Rule | Matches |
|---|---|
| `aws-access-key-id` | AWS access key IDs (`AKIA…`, `ASIA…`, `ABIA…`, `ACCA…`, `A3T…`) |
| `aws-secret-access-key` | 40-character values assigned to `aws_secret_access_key` |
| `github-pat` | GitHub tokens: `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` |
| `github-fine-grained-pat` | `github_pat_…` |
| `gitlab-pat` | `glpat-…` |
| `slack-token` | `xoxa-`, `xoxb-`, `xoxe-`, `xoxo-`, `xoxp-`, `xoxr-`, `xoxs-` |
| `slack-webhook` | `https://hooks.slack.com/services/T…/B…/…` |
| `stripe-key` | Secret and restricted keys: `sk_live_`, `sk_test_`, `rk_live_`, `rk_test_` |
| `google-api-key` | `AIza…` |
| `sendgrid-key` | `SG.….…` |
| `twilio-key` | `SK` followed by 32 hex characters |
| `npm-token` | `npm_…` |
| `pypi-token` | `pypi-…` |
| `openai-key` | `sk-…`, `sk-proj-…`, `sk-svcacct-…`, `sk-admin-…` |
| `anthropic-key` | `sk-ant-…` |
| `jwt` | Three base64url segments starting with `eyJ` |
| `private-key-block` | `-----BEGIN … PRIVATE KEY-----` (RSA, EC, DSA, OpenSSH, PGP, encrypted, PKCS#8) |

Heuristic rules, which also check that the value looks real (see [How it works](#how-it-works)):

| Rule | Matches |
|---|---|
| `db-url-with-password` | The password in any `scheme://user:password@host` URL |
| `bearer-token` | `Bearer <token>`, for random-looking tokens of 20+ characters |
| `generic-assignment` | Random-looking values of 12+ characters assigned to a name containing `api_key`, `apikey`, `secret`, `token`, `password`, `passwd`, `pwd`, `auth`, `credential` or `private_key` |

The generic rule understands the common assignment styles:

```text
STRIPE_SECRET_KEY=…            .env and shell; any prefix or suffix on the name
"api_key": "…"                 JSON
db_password: …                 YAML
apiKey := "…"                  Go
'clientSecret' => '…'          PHP
AUTH_TOKEN=`…`                 backticks
```

## What it skips

**Values that are clearly not secrets** (heuristic rules only):

- Placeholders: anything containing `example`, `changeme`, `placeholder`, `your_`, `dummy`,
  `sample`, `redacted`, `xxxxxx`, `******`, `<…>`, `${…}`, `{{…}}`, `$(…)` or `%(…)`, and
  bare words like `pass`, `password` or `secret` (as in `postgres://user:pass@host`).
- References to other values: `process.env.API_KEY`, `settings.SECRET_KEY`,
  `self.config.token`, `MY_OTHER_CONSTANT`.
- Stripe `pk_` keys, which are public by design.

**Files that rarely hold real secrets and are slow or noisy to scan:**

- Directories: `.git`, `node_modules`, `vendor`, `dist`, `build`, `target`, `.venv`, `venv`,
  `__pycache__`, `.mypy_cache`, `.pytest_cache`, `.next`, `.terraform`, `Pods`.
- Lockfiles: `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Cargo.lock`,
  `composer.lock`, `Gemfile.lock`, `go.sum`, and any `*.lock`.
- Minified and binary assets: `.min.js`, `.min.css`, `.map`, images, fonts, archives, video,
  `.wasm`.
- Any file with a NUL byte in its first 8 KB (treated as binary).
- Symlinks, which could point outside the repository.

Any of these paths can be brought back with a `!` pattern in `.commitwardenignore`.

## Suppressing false positives

### Inline

Put `commitwarden:allow` anywhere on the line, usually in a comment:

```python
TEST_KEY = "sk_test_…"  # commitwarden:allow
```

### By path: `.commitwardenignore`

A file at the repository root, in `.gitignore` syntax. Comments go on their own lines.

```gitignore
# No slash: matches the file name at any depth
*.example
# Contains a slash: relative to the repository root
fixtures/*
# Leading slash: root only
/local-only.env
# Trailing slash: a directory, at any depth
testdata/
# ** matches any number of directories
**/snapshots/*
# ! scans a path again
!fixtures/prod.yml
```

When several patterns match a path, the last one wins, as in `.gitignore`. A pattern that
matches a directory covers everything inside it.

### By fingerprint: baseline

When adopting commitwarden in an existing repository, record what it finds today and fail
only on new secrets:

```bash
commitwarden --all --json > .commitwarden-baseline.json
git add .commitwarden-baseline.json
commitwarden --all --baseline .commitwarden-baseline.json   # exit 0 until something new appears
```

The baseline can be the `--json` output as is, or just the fingerprints:

```json
{ "fingerprints": ["1a5d44a2dca1", "43b6bd32f7d6"] }
```

A baseline holds fingerprints and redacted values only, never the secrets. A missing or
malformed baseline is an error (exit `2`), never a silent pass. It hides findings; it does not
make a leaked secret safe, so rotate anything real.

## Use as a pre-commit hook

### With the pre-commit framework

Add to `.pre-commit-config.yaml` in your project:

```yaml
repos:
  - repo: https://github.com/rrezartprebreza/commitwarden
    rev: v0.1.0
    hooks:
      - id: commitwarden
```

Then:

```bash
pipx install pre-commit
pre-commit install
```

The hook runs `commitwarden --staged`, so it checks exactly what is being committed.

### As a plain git hook

```bash
printf '#!/bin/sh\nexec commitwarden --staged\n' > .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

To commit anyway in an emergency: `git commit --no-verify`.

## Use in CI

A GitHub Actions job that fails the build when a secret is pushed:

```yaml
name: commitwarden
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0          # full history, for --history
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install git+https://github.com/rrezartprebreza/commitwarden@v0.1.0
      - run: commitwarden --all
      - run: commitwarden --history
```

## How it works

1. **List the content** with git (`git diff --cached`, `git ls-files` or `git log -p`), using
   NUL-separated output and fixed options, so unusual file names and personal git settings
   (`diff.noprefix`, `core.quotePath`, colours, external diff tools) don't change the result.
2. **Skip** ignored paths and binary content.
3. **Scan line by line.** Lines are split on `\n` only, so line numbers match your editor and
   `git blame`. Lines longer than 20,000 characters are scanned up to that point.
4. **Match each rule.** For the heuristic rules a candidate must also:
   - have a [Shannon entropy](https://en.wikipedia.org/wiki/Entropy_(information_theory)) of at
     least 3.5 bits per character (generic assignments and bearer tokens), which separates
     random keys like `x9Kq2mZ7pL4w` from repetitive values like `aaaaaaaaaaaa`, and
   - not look like a placeholder or a reference to another value.

   A value already found by a provider rule is not reported again by a generic rule.
5. **Deduplicate:** one finding per secret per file and rule, at its first line (and, in
   history, its earliest commit by sort order).
6. **Apply the baseline**, sort, print, and exit `0`, `1` or `2`.

## Limitations

- **Line-based.** A secret split across lines is not reassembled. For private keys only the
  `BEGIN` line is matched, which is enough to flag the block.
- **Heuristics miss things.** The generic rules need a secret-sounding name and a random value
  of 12+ characters, so a short or dictionary-word password, or a key under an unrelated name,
  can slip through. Provider rules are much more reliable.
- **Text only.** Files are read as UTF-8; secrets inside binary files, archives or images are
  not found.
- **History covers added lines.** `--history` reports where a secret entered, not every commit
  that still contains it. Merge commits are not diffed separately.
- **It can't tell whether a key is live.** By design it never calls a provider to check.

## Development

```bash
git clone https://github.com/rrezartprebreza/commitwarden
cd commitwarden
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest              # 181 tests
.venv/bin/commitwarden --all     # the repository scans itself clean
```

Tests live in `tests/`:

- `test_detectors.py`: every rule, assignment styles, false positives, and redaction for every
  length.
- `test_allow.py`: default skips and `.commitwardenignore` patterns.
- `test_cli.py`: all three modes against real temporary git repositories, exit codes,
  baselines, odd file names and personal git config.

Fake secrets in the tests are assembled from pieces (`tests/fakes.py`), so no complete token
appears in the source and the repository passes its own scan.

## License

[MIT](https://github.com/rrezartprebreza/commitwarden/blob/main/LICENSE) © 2026 Rrezart Prebreza. See the [changelog](https://github.com/rrezartprebreza/commitwarden/blob/main/CHANGELOG.md) for release notes.
