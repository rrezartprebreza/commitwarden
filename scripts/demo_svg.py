"""Render docs/demo.svg from a real commitwarden session.

Creates a throwaway git repo, installs commitwarden as the pre-commit hook, commits a
file with (fake) secrets and gets blocked, fixes it, and commits again. Every line in the
picture is real output from that run.

    python scripts/demo_svg.py            # writes docs/demo.svg
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "demo.svg"

# Fake secrets, assembled so no full token appears in this file.
R = "x7Kq9mZ2pL4wR8tY3vB6"
AWS = "AKIA" + "IOSFODNN7EXAMPLE"
GH = "ghp_" + (R * 2)[:36]

LEAKY = (
    "import os\n"
    "\n"
    f'GITHUB_TOKEN = "{GH}"\n'
    f'AWS_ACCESS_KEY_ID = "{AWS}"\n'
    'DATABASE_URL = "postgres://app:' + "Hunter2pass9" + '@db:5432/app"\n'
)
FIXED = (
    "import os\n"
    "\n"
    'GITHUB_TOKEN = os.environ["GITHUB_TOKEN"]\n'
    'AWS_ACCESS_KEY_ID = os.environ["AWS_ACCESS_KEY_ID"]\n'
    'DATABASE_URL = os.environ["DATABASE_URL"]\n'
)


def run_session() -> list[tuple[str, str]]:
    """Return (kind, text) lines: kind is "cmd" for typed commands, "out" for output."""
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           "PYTHONUNBUFFERED": "1",
           "GIT_AUTHOR_NAME": "dev", "GIT_AUTHOR_EMAIL": "dev@example.invalid",
           "GIT_COMMITTER_NAME": "dev", "GIT_COMMITTER_EMAIL": "dev@example.invalid",
           "GIT_AUTHOR_DATE": "2026-01-01T12:00:00Z", "GIT_COMMITTER_DATE": "2026-01-01T12:00:00Z"}
    lines: list[tuple[str, str]] = []
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)

        def sh(*args: str, show: str | None = None) -> None:
            if show:
                lines.append(("cmd", show))
            proc = subprocess.run(args, cwd=repo, env=env, capture_output=True, text=True)
            # git prints hook output on stderr before its own summary on stdout.
            out = (proc.stderr + proc.stdout).rstrip("\n")
            if show and out:
                lines.extend(("out", text) for text in out.split("\n"))

        sh("git", "init", "-q", "-b", "main")
        hook = repo / ".git" / "hooks" / "pre-commit"
        hook.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m commitwarden.cli --staged 2>&1\n')
        hook.chmod(0o755)

        (repo / "settings.py").write_text(LEAKY)
        sh("git", "add", "settings.py", show="git add settings.py")
        sh("git", "commit", "-q", "-m", "Add settings", show='git commit -m "Add settings"')
        lines.append(("comment", "# commit blocked. Read the keys from the environment instead:"))
        (repo / "settings.py").write_text(FIXED)
        sh("git", "add", "settings.py", show="git add settings.py")
        sh("git", "commit", "-m", "Add settings", show='git commit -m "Add settings"')
    return [(k, t) for k, t in lines if not (k == "out" and t.startswith(" create mode"))]


COLORS = {"prompt": "#7ee787", "cmd": "#e6edf3", "out": "#c9d1d9", "comment": "#8b949e",
          "path": "#79c0ff", "rule": "#d2a8ff", "secret": "#ffa198", "fp": "#8b949e",
          "bad": "#ff7b72", "good": "#7ee787"}
FINDING = re.compile(r"^(\S+:\d+)(\s+)(\S+)(\s+)(\S+)(\s+)(\[[0-9a-f]+\])(.*)$")


def spans(kind: str, text: str) -> str:
    def s(color: str, t: str, bold: bool = False) -> str:
        weight = ' font-weight="700"' if bold else ""
        return f'<tspan fill="{COLORS[color]}"{weight}>{escape(t)}</tspan>'

    if kind == "cmd":
        return s("prompt", "$ ", True) + s("cmd", text)
    if kind == "comment":
        return s("comment", text)
    m = FINDING.match(text)
    if m:
        path, g1, rule, g2, secret, g3, fp, rest = m.groups()
        return (s("path", path) + escape(g1) + s("rule", rule) + escape(g2)
                + s("secret", secret) + escape(g3) + s("fp", fp) + escape(rest))
    if "secret(s) found" in text:
        return s("bad", text, True)
    if text.endswith("clean."):
        return s("good", text, True)
    return s("out", text)


def render(lines: list[tuple[str, str]]) -> str:
    line_h, pad_x, top = 22, 22, 54
    width = 900
    height = top + line_h * len(lines) + 24
    rows = []
    for i, (kind, text) in enumerate(lines):
        delay = 0.4 + i * (0.55 if kind == "cmd" else 0.18)
        y = top + i * line_h
        rows.append(f'<text class="l" x="{pad_x}" y="{y}" style="animation-delay:{delay:.2f}s">'
                    f"{spans(kind, text)}</text>")
    body = "\n  ".join(rows)
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="commitwarden blocking a commit that contains secrets, then allowing it once they are removed">
  <title>commitwarden demo</title>
  <style>
    text {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace; font-size: 14px; white-space: pre; }}
    .l {{ opacity: 0; animation: show 0.25s ease-out forwards; }}
    @keyframes show {{ to {{ opacity: 1; }} }}
    @media (prefers-reduced-motion: reduce) {{ .l {{ opacity: 1; animation: none; }} }}
  </style>
  <rect width="{width}" height="{height}" rx="10" fill="#0d1117"/>
  <rect width="{width}" height="34" rx="10" fill="#161b22"/>
  <rect y="24" width="{width}" height="10" fill="#161b22"/>
  <circle cx="20" cy="17" r="6" fill="#ff5f57"/>
  <circle cx="40" cy="17" r="6" fill="#febc2e"/>
  <circle cx="60" cy="17" r="6" fill="#28c840"/>
  <text x="{width // 2}" y="22" text-anchor="middle" fill="#8b949e" style="font-size:12px">commitwarden as a pre-commit hook</text>
  {body}
</svg>
"""


def main() -> None:
    lines = run_session()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(render(lines))
    for kind, text in lines:
        print(("$ " if kind == "cmd" else "  ") + text)
    print(f"\nwrote {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
