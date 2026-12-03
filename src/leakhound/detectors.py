"""Detection rules, entropy, redaction, fingerprinting."""
from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: re.Pattern[str]
    group: int = 1
    entropy_floor: float | None = None


def _r(name: str, regex: str, group: int = 1, entropy_floor: float | None = None) -> Rule:
    return Rule(name, re.compile(regex), group, entropy_floor)


RULES: tuple[Rule, ...] = (
    _r("aws-access-key-id", r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b"),
    _r("aws-secret-access-key",
       r"(?i)aws_secret_access_key\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})[\"']?"),
    _r("github-pat", r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
    _r("github-fine-grained-pat", r"\bgithub_pat_[A-Za-z0-9_]{82}\b"),
    _r("gitlab-pat", r"\bglpat-[A-Za-z0-9_\-]{20}\b"),
    _r("slack-token", r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
    _r("slack-webhook",
       r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
    _r("stripe-key", r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    _r("google-api-key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    _r("sendgrid-key", r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),
    _r("twilio-key", r"\bSK[0-9a-fA-F]{32}\b"),
    _r("npm-token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    _r("pypi-token", r"\bpypi-[A-Za-z0-9_\-]{50,}\b"),
    _r("openai-key", r"\bsk-[A-Za-z0-9]{20,}\b"),
    _r("anthropic-key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"),
    _r("private-key-block",
       r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    _r("jwt", r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    _r("db-url-with-password", r"\b[a-z][a-z0-9+.\-]*://[^:@/\s]+:([^@/\s]{4,})@"),
    _r("generic-assignment",
       r"(?i)\b(?:api[_-]?key|secret|token|passwd|password|auth|credential)"
       r"\s*[:=]\s*[\"']?([A-Za-z0-9_\-+/=.]{12,})[\"']?",
       entropy_floor=3.5),
)

MAX_LINE = 20_000
MAX_SECRET = 4_096


def entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def redact(secret: str) -> str:
    if len(secret) <= 8:
        return secret[:2] + "…"
    return f"{secret[:6]}…{secret[-4:]}"


def fingerprint(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()[:12]


@dataclass(frozen=True)
class Finding:
    path: str
    line_no: int
    rule: str
    secret: str
    line_text: str

    @property
    def redacted(self) -> str:
        return redact(self.secret)

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.secret)

    def sort_key(self) -> tuple[str, int, str]:
        return (self.path, self.line_no, self.rule)


def scan_line(line: str, path: str, line_no: int, *, use_entropy: bool = True) -> list[Finding]:
    if "leakhound:allow" in line:
        return []
    line = line[:MAX_LINE]
    out: list[Finding] = []
    seen: set[str] = set()
    for rule in RULES:
        if rule.entropy_floor is not None and not use_entropy:
            continue
        for m in rule.pattern.finditer(line):
            secret = (m.group(rule.group) or "").strip().strip("\"'")
            if not secret or secret in seen:
                continue
            if rule.entropy_floor is not None and entropy(secret) < rule.entropy_floor:
                continue
            seen.add(secret)
            out.append(Finding(path, line_no, rule.name, secret[:MAX_SECRET], line.strip()))
    return out
