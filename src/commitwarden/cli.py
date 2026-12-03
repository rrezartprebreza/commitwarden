"""commitwarden CLI."""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

from . import __version__
from .allow import is_ignored, load_ignores, looks_binary
from .detectors import Finding, scan_line

EXIT_CLEAN, EXIT_FOUND, EXIT_ERROR = 0, 1, 2

# Settings that keep git output parseable whatever the user's config says.
_GIT_BASE = ["git", "-c", "core.quotePath=false", "-c", "color.ui=never"]
_COMMIT_MARK = "commitwarden-commit "
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


class ScanError(Exception):
    """A problem the user must fix; reported with exit code 2."""


def _git_bytes(*args: str, cwd: Path) -> bytes:
    try:
        proc = subprocess.run([*_GIT_BASE, *args], cwd=cwd, capture_output=True)
    except OSError as exc:  # git not installed
        raise ScanError(f"cannot run git: {exc}") from exc
    if proc.returncode != 0:
        msg = proc.stderr.decode("utf-8", "replace").strip()
        raise ScanError(msg or f"git {' '.join(args)} failed")
    return proc.stdout


def _git(*args: str, cwd: Path) -> str:
    return _git_bytes(*args, cwd=cwd).decode("utf-8", "replace")


def _nul_list(out: str) -> list[str]:
    return [p for p in out.split("\0") if p]


def repo_root() -> Path:
    return Path(_git("rev-parse", "--show-toplevel", cwd=Path.cwd()).strip())


def staged_files(root: Path) -> list[str]:
    return _nul_list(_git("diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR",
                          "--no-renames", cwd=root))


def all_files(root: Path) -> list[str]:
    return _nul_list(_git("ls-files", "-z", "--cached", "--others", "--exclude-standard",
                          cwd=root))


def read_staged(root: Path, path: str) -> bytes:
    return _git_bytes("cat-file", "blob", f":{path}", cwd=root)


def scan_bytes(data: bytes, path: str, use_entropy: bool) -> list[Finding]:
    if looks_binary(data):
        return []
    findings: list[Finding] = []
    # Split on "\n" only, so line numbers match git and editors (str.splitlines also breaks on \f,  …).
    for i, line in enumerate(data.decode("utf-8", "replace").split("\n"), 1):
        findings.extend(scan_line(line.rstrip("\r"), path, i, use_entropy=use_entropy))
    return findings


def scan_staged(root: Path, extra: list[str], use_entropy: bool) -> list[Finding]:
    out: list[Finding] = []
    for path in staged_files(root):
        if is_ignored(path, extra):
            continue
        out.extend(scan_bytes(read_staged(root, path), path, use_entropy))
    return out


def scan_worktree(root: Path, extra: list[str], use_entropy: bool) -> list[Finding]:
    out: list[Finding] = []
    for path in all_files(root):
        if is_ignored(path, extra):
            continue
        fp = root / path
        # Symlinks may point outside the repository; deleted files are still listed by git.
        if fp.is_symlink() or not fp.is_file():
            continue
        out.extend(scan_bytes(fp.read_bytes(), path, use_entropy))
    return out


def _diff_path(header: str) -> str | None:
    """Path from a "+++ b/path" line; None for "+++ /dev/null"."""
    p = header[4:].rstrip("\t")
    if p.startswith('"') and p.endswith('"'):
        p = p[1:-1]
    return p[2:] if p.startswith("b/") else None


def scan_history(root: Path, extra: list[str], use_entropy: bool,
                 max_commits: int | None) -> list[Finding]:
    """Scan lines added by every commit on every ref, with their line numbers in that commit."""
    args = ["log", "-p", "--all", "--unified=0", "--no-color", "--no-ext-diff",
            "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/",
            f"--format=format:{_COMMIT_MARK}%H"]
    if max_commits:
        args.append(f"-n{max_commits}")
    out: list[Finding] = []
    commit, path, line_no = "", None, 0
    for raw in _git(*args, cwd=root).split("\n"):
        raw = raw.rstrip("\r")
        if raw.startswith(_COMMIT_MARK):
            commit, path, line_no = raw[len(_COMMIT_MARK):].strip(), None, 0
        elif raw.startswith("diff --git "):
            path, line_no = None, 0
        elif raw.startswith("+++ "):
            path = _diff_path(raw)
        elif raw.startswith("@@"):
            m = _HUNK.match(raw)
            line_no = int(m.group(1)) - 1 if m else 0
        elif raw.startswith("+"):
            line_no += 1
            if path is None or is_ignored(path, extra):
                continue
            out.extend(scan_line(raw[1:], path, line_no, use_entropy=use_entropy,
                                 commit=commit))
    return out


def load_baseline(path: Path | None) -> set[str]:
    """Fingerprints from {"fingerprints": [...]} or a list of findings (--json output)."""
    if path is None:
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ScanError(f"cannot read baseline {path}: {exc.strerror or exc}") from exc
    except json.JSONDecodeError as exc:
        raise ScanError(f"baseline {path} is not valid JSON: {exc}") from exc
    if isinstance(data, dict) and isinstance(data.get("fingerprints"), list):
        items = data["fingerprints"]
    elif isinstance(data, list):
        items = [d.get("fingerprint") if isinstance(d, dict) else d for d in data]
    else:
        raise ScanError(f'baseline {path} must be a list of findings or {{"fingerprints": [...]}}')
    return {str(x) for x in items if x}


def dedupe(findings: list[Finding]) -> list[Finding]:
    """One finding per (path, rule, secret): the first by path, line and commit."""
    seen: set[tuple[str, str, str]] = set()
    out = []
    for f in sorted(findings, key=Finding.sort_key):
        key = (f.path, f.rule, f.fingerprint)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def _positive_int(text: str) -> int:
    try:
        n = int(text)
    except ValueError:
        n = 0
    if n < 1:
        raise argparse.ArgumentTypeError("must be a positive whole number")
    return n


def _to_json(f: Finding) -> dict[str, object]:
    d: dict[str, object] = {"path": f.path, "line": f.line_no, "rule": f.rule,
                            "secret": f.redacted, "fingerprint": f.fingerprint}
    if f.commit:
        d["commit"] = f.commit
    return d


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="commitwarden",
                                 description="Catch secrets before they're committed.")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--staged", action="store_true", help="scan staged changes (default)")
    mode.add_argument("--all", action="store_true", help="scan tracked + untracked files")
    mode.add_argument("--history", action="store_true", help="scan commit history")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--baseline", type=Path, help="suppress known fingerprints")
    ap.add_argument("--no-entropy", action="store_true", help="skip entropy-based rules")
    ap.add_argument("--max-commits", type=_positive_int, help="limit history depth")
    ap.add_argument("-q", "--quiet", action="store_true", help="print nothing; use the exit code")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args(argv)

    try:
        root = repo_root()
        baseline = load_baseline(args.baseline)
        extra = load_ignores(root)
        use_entropy = not args.no_entropy
        if args.history:
            found = scan_history(root, extra, use_entropy, args.max_commits)
        elif args.all:
            found = scan_worktree(root, extra, use_entropy)
        else:
            found = scan_staged(root, extra, use_entropy)
    except (ScanError, OSError) as exc:
        print(f"commitwarden: {exc}", file=sys.stderr)
        return EXIT_ERROR

    findings = [f for f in dedupe(found) if f.fingerprint not in baseline]

    if args.json:
        print(json.dumps([_to_json(f) for f in findings], indent=2))
    elif findings and not args.quiet:
        for f in findings:
            where = f"  (commit {f.commit[:10]})" if f.commit else ""
            print(f"{f.path}:{f.line_no}  {f.rule}  {f.redacted}  [{f.fingerprint}]{where}")
        print(f"\n{len(findings)} secret(s) found.", file=sys.stderr)
    elif not args.quiet:
        print("commitwarden: clean.", file=sys.stderr)

    return EXIT_FOUND if findings else EXIT_CLEAN


if __name__ == "__main__":
    raise SystemExit(main())
