"""Ignore rules: default skips, .leakhoundignore globs, binary sniffing."""
from __future__ import annotations

import fnmatch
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
    f = root / ".leakhoundignore"
    if not f.is_file():
        return []
    pats = []
    for raw in f.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            pats.append(line.lstrip("!"))
    return pats


def is_ignored(path: str, extra: list[str]) -> bool:
    parts = path.split("/")
    if any(p in DEFAULT_SKIP_DIRS for p in parts[:-1]):
        return True
    if parts[-1] in DEFAULT_SKIP_FILES:
        return True
    if path.endswith(SKIP_SUFFIXES):
        return True
    return any(fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(parts[-1], pat)
               for pat in extra)


def looks_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]
