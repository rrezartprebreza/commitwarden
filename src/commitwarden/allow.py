"""Ignore rules: default skips, .commitwardenignore globs, binary sniffing."""
from __future__ import annotations

from fnmatch import fnmatchcase
from pathlib import Path

DEFAULT_SKIP_DIRS = {
    ".git", "node_modules", "vendor", "dist", "build", ".venv", "venv",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".next", "target",
    ".terraform", "Pods",
}
DEFAULT_SKIP_FILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "Cargo.lock", "composer.lock", "Gemfile.lock", "go.sum",
}
SKIP_SUFFIXES = (".min.js", ".min.css", ".map", ".lock", ".png", ".jpg",
                 ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz",
                 ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mov", ".wasm")


def load_ignores(root: Path) -> list[str]:
    """Patterns from .commitwardenignore, in order; a leading "!" re-includes a path."""
    f = root / ".commitwardenignore"
    if not f.is_file():
        return []
    pats = []
    for raw in f.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            pats.append(line)
    return pats


def _default_skip(path: str) -> bool:
    parts = path.split("/")
    return (any(p in DEFAULT_SKIP_DIRS for p in parts[:-1])
            or parts[-1] in DEFAULT_SKIP_FILES
            or path.endswith(SKIP_SUFFIXES))


def _matches(path: str, pat: str) -> bool:
    """gitignore-style: "*.env" matches any basename, "a/b" and "/a" are rooted,
    "dir/" matches only directories, and a matching directory covers what's under it."""
    dir_only = pat.endswith("/")
    rooted = pat.startswith("/") or "/" in pat.rstrip("/")
    pat = pat.strip("/")
    parts = path.split("/")
    # Directories containing the file, then (unless dir-only) the file itself.
    candidates = ["/".join(parts[:i]) for i in range(1, len(parts))]
    if not dir_only:
        candidates.append(path)
    alt = pat[3:] if pat.startswith("**/") else None
    for c in candidates:
        if rooted and fnmatchcase(c, pat):
            return True
        base = c.rsplit("/", 1)[-1]
        if not rooted and fnmatchcase(base, pat):
            return True
        if alt is not None and (fnmatchcase(base, alt) or fnmatchcase(c, alt)):
            return True
    return False


def is_ignored(path: str, extra: list[str]) -> bool:
    ignored = _default_skip(path)
    for pat in extra:  # last matching pattern wins, like .gitignore
        neg = pat.startswith("!")
        if _matches(path, pat[1:] if neg else pat):
            ignored = not neg
    return ignored


def looks_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]
