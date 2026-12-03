"""leakhound CLI."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from .allow import is_ignored, load_ignores, looks_binary
from .detectors import Finding, scan_line

EXIT_CLEAN, EXIT_FOUND, EXIT_ERROR = 0, 1, 2


def _git(*args: str, cwd: Path, check: bool = True) -> str:
    proc = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git {' '.join(args)} failed")
    return proc.stdout


def repo_root() -> Path:
    return Path(_git("rev-parse", "--show-toplevel", cwd=Path.cwd()).strip())


def staged_files(root: Path) -> list[str]:
    out = _git("diff", "--cached", "--name-only", "--diff-filter=ACMR",
               cwd=root).splitlines()
    return [p for p in out if p]


def all_files(root: Path) -> list[str]:
    out = _git("ls-files", "--cached", "--others", "--exclude-standard",
               cwd=root).splitlines()
    return [p for p in out if p]


def read_staged(root: Path, path: str) -> bytes:
    proc = subprocess.run(["git", "show", f":{path}"], cwd=root, capture_output=True)
    return proc.stdout


def scan_bytes(data: bytes, path: str, use_entropy: bool) -> list[Finding]:
    if looks_binary(data):
        return []
    findings: list[Finding] = []
    for i, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
        findings.extend(scan_line(line, path, i, use_entropy=use_entropy))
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
        if not fp.is_file():
            continue
        out.extend(scan_bytes(fp.read_bytes(), path, use_entropy))
    return out


def scan_history(root: Path, extra: list[str], use_entropy: bool,
                 max_commits: int | None) -> list[Finding]:
    args = ["log", "-p", "--all", "--unified=0", "--no-color"]
    if max_commits:
        args.insert(2, f"-n{max_commits}")
    out: list[Finding] = []
    path, line_no = "?", 0
    for raw in _git(*args, cwd=root, check=False).splitlines():
        if raw.startswith("+++ b/"):
            path, line_no = raw[6:], 0
        elif raw.startswith("+++ "):
            path, line_no = "?", 0
        elif raw.startswith("+"):
            line_no += 1
            if path == "?" or is_ignored(path, extra):
                continue
            out.extend(scan_line(raw[1:], path, line_no, use_entropy=use_entropy))
    return out


def load_baseline(path: Path | None) -> set[str]:
    if not path or not path.is_file():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return set(data.get("fingerprints", []))
        return {d["fingerprint"] for d in data if "fingerprint" in d}
    except (json.JSONDecodeError, OSError, TypeError):
        return set()


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str]] = set()
    out = []
    for f in sorted(findings, key=Finding.sort_key):
        key = (f.path, f.rule, f.fingerprint)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="leakhound",
                                 description="Catch secrets before they're committed.")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--staged", action="store_true", help="scan staged changes (default)")
    mode.add_argument("--all", action="store_true", help="scan tracked + untracked files")
    mode.add_argument("--history", action="store_true", help="scan commit history")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--baseline", type=Path, help="suppress known fingerprints")
    ap.add_argument("--no-entropy", action="store_true", help="skip generic entropy rule")
    ap.add_argument("--max-commits", type=int, help="limit history depth")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args(argv)

    try:
        root = repo_root()
    except RuntimeError as exc:
        print(f"leakhound: {exc}", file=sys.stderr)
        return EXIT_ERROR

    use_entropy = not args.no_entropy
    extra = load_ignores(root)

    try:
        if args.history:
            found = scan_history(root, extra, use_entropy, args.max_commits)
        elif args.all:
            found = scan_worktree(root, extra, use_entropy)
        else:
            found = scan_staged(root, extra, use_entropy)
    except (RuntimeError, OSError) as exc:
        print(f"leakhound: {exc}", file=sys.stderr)
        return EXIT_ERROR

    baseline = load_baseline(args.baseline)
    findings = [f for f in dedupe(found) if f.fingerprint not in baseline]

    if args.json:
        print(json.dumps([{
            "path": f.path, "line": f.line_no, "rule": f.rule,
            "secret": f.redacted, "fingerprint": f.fingerprint,
        } for f in findings], indent=2))
    elif findings and not args.quiet:
        for f in findings:
            print(f"{f.path}:{f.line_no}  {f.rule}  {f.redacted}  [{f.fingerprint}]")
        print(f"\n{len(findings)} secret(s) found.", file=sys.stderr)
    elif not args.quiet:
        print("leakhound: clean.", file=sys.stderr)

    return EXIT_FOUND if findings else EXIT_CLEAN


if __name__ == "__main__":
    raise SystemExit(main())
