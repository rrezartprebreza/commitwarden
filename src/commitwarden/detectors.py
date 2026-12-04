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
    group: int = 0
    entropy_floor: float | None = None
    # Loose rules (generic assignments, URLs) also reject placeholders and code references.
    loose: bool = False
    # If set, the "key" group of the match must contain this pattern (checked outside the regex).
    key_filter: re.Pattern[str] | None = None


def _r(name: str, regex: str, group: int | None = None,
       entropy_floor: float | None = None, loose: bool = False,
       key_filter: str | None = None) -> Rule:
    pattern = re.compile(regex)
    if group is None:
        # Secret is the "secret" group, else the first capture group, else the whole match.
        group = pattern.groupindex.get("secret", 1 if pattern.groups else 0)
    kf = re.compile(key_filter, re.IGNORECASE) if key_filter else None
    return Rule(name, pattern, group, entropy_floor, loose, kf)


# Words that make a key name secret-sounding, anywhere in it: STRIPE_SECRET_KEY, dbPassword, x-api-key.
# Matched against the whole name after the regex, not inside it: searching for a word inside an
# identifier in the regex itself backtracks quadratically on long runs of identifier characters.
_SECRET_WORDS = r"api[_\-]?key|secret|token|passw(?:or)?d|pwd|auth|credential|private[_\-]?key"

RULES: tuple[Rule, ...] = (
    _r("aws-access-key-id", r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b"),
    _r("aws-secret-access-key",
       r"(?i)aws_secret_access_key[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"),
    _r("github-pat", r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
    _r("github-fine-grained-pat", r"\bgithub_pat_[A-Za-z0-9_]{82}\b"),
    _r("gitlab-pat", r"\bglpat-[A-Za-z0-9_\-]{20}\b"),
    _r("slack-token", r"\bxox[abeoprs]-[A-Za-z0-9\-]{10,}\b"),
    _r("slack-webhook",
       r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
    # pk_ keys are publishable by design, so only secret (sk_) and restricted (rk_) keys.
    _r("stripe-key", r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    _r("google-api-key", r"\bAIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])"),
    _r("sendgrid-key", r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}(?![A-Za-z0-9_\-])"),
    _r("twilio-key", r"\bSK[0-9a-fA-F]{32}\b"),
    _r("npm-token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    _r("pypi-token", r"\bpypi-[A-Za-z0-9_\-]{50,}"),
    _r("anthropic-key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),
    # Classic sk-… and project/service-account keys (sk-proj-…, sk-svcacct-…); not Anthropic's sk-ant-.
    _r("openai-key", r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}"),
    _r("private-key-block",
       r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
    _r("jwt", r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    _r("db-url-with-password", r"\b[a-z][a-z0-9+.\-]{0,30}://[^:@/\s]+:([^@/\s]{4,})@", loose=True),
    _r("bearer-token", r"(?i)\bbearer\s+([A-Za-z0-9_\-.=+/]{20,})",
       entropy_floor=3.5, loose=True),
    _r("generic-assignment",
       r"(?<![\w.\-])(?P<key>[\w.\-]+)[\"']?\s*(?::=|=>|[:=])\s*[\"'`]?"
       r"(?P<secret>[A-Za-z0-9_\-+/=.]{12,})",
       entropy_floor=3.5, loose=True, key_filter=_SECRET_WORDS),
)

MAX_LINE = 20_000
MAX_SECRET = 4_096

_PLACEHOLDER_WORDS = ("example", "changeme", "change_me", "placeholder", "your_", "your-",
                      "yourkey", "redacted", "dummy", "sample", "xxxxxx", "******", "<", ">",
                      "${", "{{", "%(", "$(")
# Whole values that are documentation, as in postgres://user:pass@host
_PLACEHOLDER_VALUES = {"pass", "password", "passwd", "pwd", "secret", "token", "user"}
# process.env.API_KEY, settings.SECRET_KEY, self.config.token
_CODE_PATH = re.compile(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$")
# MY_OTHER_CONSTANT, get_auth_token: names, not values (no digits)
_IDENTIFIER = re.compile(r"^(?:[A-Z]+(?:_[A-Z]+)+|[a-z]+(?:_[a-z]+)+)$")


def entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def redact(secret: str) -> str:
    """Show a short prefix (and suffix for long values); never more than half the secret."""
    n = len(secret)
    if n < 12:
        return secret[:2] + "…"
    return f"{secret[:min(6, n // 4)]}…{secret[-min(4, n // 6):]}"


def fingerprint(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()[:12]


def looks_like_placeholder(value: str) -> bool:
    low = value.lower()
    if low in _PLACEHOLDER_VALUES or any(w in low for w in _PLACEHOLDER_WORDS):
        return True
    return bool(_CODE_PATH.match(value) or _IDENTIFIER.match(value))


@dataclass(frozen=True)
class Finding:
    path: str
    line_no: int
    rule: str
    secret: str
    line_text: str
    commit: str = ""

    @property
    def redacted(self) -> str:
        return redact(self.secret)

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.secret)

    def sort_key(self) -> tuple[str, int, str, str]:
        return (self.path, self.line_no, self.rule, self.commit)


def scan_line(line: str, path: str, line_no: int, *, use_entropy: bool = True,
              commit: str = "") -> list[Finding]:
    if "commitwarden:allow" in line:
        return []
    line = line[:MAX_LINE]
    out: list[Finding] = []
    seen: set[str] = set()
    for rule in RULES:
        if rule.entropy_floor is not None and not use_entropy:
            continue
        for m in rule.pattern.finditer(line):
            if rule.key_filter is not None and not rule.key_filter.search(m.group("key")):
                continue
            secret = (m.group(rule.group) or "").strip().strip("\"'`")
            if not secret or secret in seen:
                continue
            if rule.entropy_floor is not None and entropy(secret) < rule.entropy_floor:
                continue
            if rule.loose and looks_like_placeholder(secret):
                continue
            seen.add(secret)
            out.append(Finding(path, line_no, rule.name, secret[:MAX_SECRET], line.strip(), commit))
    return out
