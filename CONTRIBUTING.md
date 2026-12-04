# Contributing

Thanks for helping make commitwarden better. Bug reports, false positives, missed secret
formats and pull requests are all welcome.

## Ground rules

These keep the tool trustworthy, and pull requests that break them can't be merged:

- **No runtime dependencies.** Standard library only. Test-only tools go in the `dev` extra.
- **No network access**, ever.
- **Never print a full secret.** Everything that reaches output goes through `redact()`.
- **Output stays deterministic:** same repository, same output, same order.
- **Never put a real secret anywhere,** including issues, tests and commit messages.

## Setup

```bash
git clone https://github.com/rrezartprebreza/commitwarden
cd commitwarden
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest
```

Before opening a pull request, make sure these pass:

```bash
.venv/bin/pytest
.venv/bin/commitwarden --all                                                # the repo scans itself clean
.venv/bin/commitwarden --history --baseline .github/history-baseline.json  # so does its history
```

CI runs the same checks on Python 3.10 to 3.13.

## Project layout

| Path | What it holds |
|---|---|
| `src/commitwarden/detectors.py` | Rules, entropy, placeholder filtering, redaction, fingerprints, `scan_line` |
| `src/commitwarden/allow.py` | Default skips, `.commitwardenignore` matching, binary detection |
| `src/commitwarden/cli.py` | git access, the three scan modes, baselines, output, exit codes |
| `tests/fakes.py` | Fake secrets, assembled from pieces |
| `scripts/demo_svg.py` | Regenerates `docs/demo.svg` from a real session |

## Adding a provider rule

1. **Add the rule** to `RULES` in `src/commitwarden/detectors.py`. Use the most specific
   pattern the provider documents (a fixed prefix plus exact length beats a generic match).
   Put it before broader rules that could match the same text (`anthropic-key` comes
   before `openai-key`, for example).
2. **Keep it linear.** Avoid a nested or unbounded repetition that can backtrack, and bound
   free-form parts (`{0,30}` rather than `*`). `test_long_lines_scan_in_linear_time`
   catches the common cases; add your rule's worst case to it.
3. **Add a fake** in `tests/fakes.py`, built from pieces (`"xoxb-" + "1234567890-" + R`),
   so that no complete token appears in the source. Real-looking tokens in a repository
   trigger push protection and secret scanners, including this one.
   `test_every_rule_has_a_case` fails until the rule has one.
4. **Add negative cases** to `test_not_secrets` for anything similar that must *not* match.
5. **List it** in the README's rule table and in `CHANGELOG.md`.

## Reporting a false positive or a missed secret

Use the issue templates. Describe the format or paste a **fake** value with the same shape,
never the real one. For security problems, see [SECURITY.md](SECURITY.md) instead.

## Commits and pull requests

- Conventional commit subjects: `feat: ...`, `fix: ...`, `docs: ...`, `ci: ...`, `chore: ...`.
- One change per pull request, with tests.
- Changes to output or behaviour go in `CHANGELOG.md` under an "Unreleased" heading.
- If output changes, regenerate the demo: `.venv/bin/python scripts/demo_svg.py`.

## Releasing (maintainer)

1. Set `version` in `pyproject.toml`, move the "Unreleased" notes in `CHANGELOG.md` under the
   new version, commit and push.
2. Publish a GitHub release with the tag `vX.Y.Z`. The Release workflow checks that the tag
   matches the version, builds the package, tests the built wheel and attaches the wheel and
   sdist to the release.
3. Upload those files to PyPI by hand, with a token scoped to the commitwarden project:

   ```bash
   rm -rf dist && gh release download vX.Y.Z --dir dist --pattern '*.whl' --pattern '*.tar.gz'
   python -m twine upload dist/*
   ```

PyPI trusted publishing isn't used: it doesn't accept the immutable OIDC subject GitHub gives
repositories created after July 15, 2026, and GitHub has no setting to switch it back.

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
