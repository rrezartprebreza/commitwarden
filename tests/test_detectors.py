import random
import string

import pytest

from fakes import AWS_KEY, PROVIDER_CASES, R
from commitwarden.detectors import RULES, entropy, fingerprint, redact, scan_line


def rules(line: str, **kw) -> list[str]:
    return [f.rule for f in scan_line(line, "a.py", 1, **kw)]


def test_every_rule_has_a_case():
    assert {r.name for r in RULES} == set(PROVIDER_CASES)


@pytest.mark.parametrize("rule", sorted(PROVIDER_CASES))
def test_rule_detects_exactly_its_secret(rule):
    line, secret = PROVIDER_CASES[rule]
    found = scan_line(line, "a.py", 7)
    assert [(f.rule, f.secret, f.line_no) for f in found] == [(rule, secret, 7)]


@pytest.mark.parametrize("line", [
    '"api_key": "x9Kq2mZ7pL4wQ3"',          # JSON  commitwarden:allow
    "db_password: Zr8Qm4vT1xLp",             # YAML  commitwarden:allow
    "export GITHUB_TOKEN=x9Kq2mZ7pL4w",      # shell  commitwarden:allow
    'apiKey := "x9Kq2mZ7pL4w"',              # Go  commitwarden:allow
    "'clientSecret' => 'x9Kq2mZ7pL4w',",     # PHP  commitwarden:allow
    "AUTH_TOKEN=`x9Kq2mZ7pL4w`",            # commitwarden:allow
])
def test_generic_assignment_styles(line):
    assert rules(line) == ["generic-assignment"]


@pytest.mark.parametrize("line", [
    'api_key = "aaaaaaaaaaaa"',                              # low entropy
    'api_key = "short9Kq"',                                  # too short
    'STRIPE_PUBLISHABLE_KEY = "pk_' + "live_" + R + '"',     # publishable by design
    "token = process.env.GITHUB_TOKEN",
    "password = settings.DB_PASSWORD",
    'api_key = "your_api_key_here"',
    "secret = MY_OTHER_CONSTANT_NAME",
    "DATABASE_URL=postgres://user:${DB_PASSWORD}@db/app",
    "url = postgres://user:<password>@db/app",
    "see postgres://user:pass@host or mysql://root:password@db",
    'tokenizer = AutoTokenizer.from_pretrained("bert")',
    "max_tokens = 4096",
    'author = "Jane Doe"',
    'headers["Authorization"] = "Bearer " + token',
    "Authorization: Bearer <token>",
])
def test_not_secrets(line):
    assert rules(line) == []


def test_anthropic_key_is_not_also_reported_as_openai():
    assert rules(PROVIDER_CASES["anthropic-key"][0]) == ["anthropic-key"]


def test_provider_match_wins_over_generic():
    _, tok = PROVIDER_CASES["github-pat"]
    assert rules(f'token = "{tok}"') == ["github-pat"]


def test_inline_allow_suppresses():
    assert rules(f"x = {AWS_KEY}  # commitwarden:allow") == []


def test_no_entropy_skips_only_entropy_rules():
    assert rules('api_key = "x9Kq2mZ7pL4w"', use_entropy=False) == []  # commitwarden:allow
    assert rules(f"x = {AWS_KEY}", use_entropy=False) == ["aws-access-key-id"]


def test_very_long_line_is_bounded():
    assert rules("a" * 100_000 + AWS_KEY) == []  # past MAX_LINE
    assert rules(AWS_KEY + "  " + "a" * 100_000) == ["aws-access-key-id"]


def test_redaction_keeps_prefix_and_suffix_for_long_secrets():
    r = redact(AWS_KEY)
    assert r.startswith("AKIAI") and r.endswith("PLE") and AWS_KEY not in r


@pytest.mark.parametrize("n", range(3, 80))
def test_redaction_never_reveals_half_the_secret(n):
    rng = random.Random(n)
    s = "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(n))
    r = redact(s)
    revealed = len(r) - 1  # minus the ellipsis
    assert s not in r
    assert revealed <= max(2, n // 2)


def test_fingerprint_is_stable():
    assert fingerprint("abc") == fingerprint("abc")
    assert fingerprint("abc") != fingerprint("abd")
    assert len(fingerprint("abc")) == 12


def test_entropy_orders_correctly():
    assert entropy("") == 0.0
    assert entropy("aaaaaaaaaaaa") < entropy("x9Kq2mZ7pL4w")
