# Security policy

commitwarden handles secrets, so problems in it can matter. Thank you for reporting them
responsibly.

## Reporting a vulnerability

**Please do not open a public issue.** Report privately through GitHub:

1. Go to the [Security tab](https://github.com/rrezartprebreza/commitwarden/security) of this repository.
2. Click **Report a vulnerability**.
3. Describe the problem, how to reproduce it, and its impact.

You should get a first response within 7 days. Once a fix is released, the advisory is
published and you are credited, unless you prefer not to be.

**Never include a real secret in a report.** Use fake values, such as AWS's documented
example key `AKIA` + `IOSFODNN7EXAMPLE`, or describe the format.

## What counts as a vulnerability

Things that break the promises commitwarden makes:

- **Printing a secret in full,** or more than the redacted prefix and suffix, in any
  output mode (text, `--json`, errors, tracebacks).
- **Any network access.** commitwarden must never send anything anywhere.
- **Running code or writing files** because of the content of a scanned repository
  (file names, file contents, git config, hooks).
- **Reading outside the repository,** for example by following symlinks.
- **Denial of service:** input that makes a scan hang or take far longer than its size
  suggests, such as regular expressions that backtrack catastrophically.
- **A scan reporting "clean" (exit 0) when it failed** to read what it was asked to scan.

## What is not a vulnerability

These are ordinary bugs; please open a normal issue using the templates:

- A secret format it doesn't detect ("missed secret").
- A value it flags that isn't a secret ("false positive").

commitwarden is a local first line of defence. It is not a guarantee that a repository
contains no secrets, and missing a format is a detection gap, not a security flaw.

## Supported versions

Only the latest release receives fixes.
