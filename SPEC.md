# commitwarden

Catch secrets before they're committed. Local, fast, zero-config, no telemetry.

## Problem
Credentials reach git history constantly. Existing scanners are heavy binaries,
require config, or phone home. Developers disable them.

## Non-goals
- Not a replacement for server-side scanning or a secrets manager.
- Not a git-history rewrite tool.
- No network calls. Ever.

## Detection
1. High-confidence provider patterns.
2. Generic key/value assignments above a Shannon-entropy floor.
3. Inline `commitwarden:allow` and `.commitwardenignore` globs.
4. Baseline file of accepted fingerprints.

## CLI
commitwarden [--staged|--all|--history] [--json] [--baseline PATH] [--no-entropy]
          [--max-commits N] [-q]

Exit: 0 clean, 1 findings, 2 error.

## Invariants
- Never print a full secret.
- Never touch the network.
- Skip binaries, lockfiles, minified assets.
- Deterministic ordering.
