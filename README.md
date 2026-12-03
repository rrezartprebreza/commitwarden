# leakhound

Catch secrets before they're committed. No config, no network, no telemetry.

    pipx install .

    leakhound --staged      # what the pre-commit hook runs
    leakhound --all         # whole worktree
    leakhound --history     # commit history

Exit 0 clean, 1 findings, 2 error.

## Suppressing false positives

Inline:

    STRIPE_KEY=sk_test_...  # leakhound:allow

By path, in `.leakhoundignore` (gitignore-style globs):

    fixtures/*
    *.example

By fingerprint, in a baseline you commit:

    leakhound --all --json > baseline.json   # edit, keep only "fingerprints"
    leakhound --all --baseline baseline.json

## pre-commit

    pipx install pre-commit
    pre-commit install
