from leakhound.detectors import entropy, fingerprint, redact, scan_line


def test_aws_key_detected():
    f = scan_line("aws = AKIAIOSFODNN7EXAMPLE", "a.py", 1)
    assert any(x.rule == "aws-access-key-id" for x in f)


def test_redaction_hides_middle():
    s = "AKIAIOSFODNN7EXAMPLE"
    r = redact(s)
    assert r.startswith("AKIAIO") and r.endswith("MPLE") and s not in r


def test_fingerprint_is_stable():
    assert fingerprint("abc") == fingerprint("abc")
    assert fingerprint("abc") != fingerprint("abd")


def test_entropy_orders_correctly():
    assert entropy("aaaaaaaaaaaa") < entropy("x9Kq2mZ7pL4w")


def test_generic_needs_entropy():
    assert scan_line('api_key = "aaaaaaaaaaaa"', "a.py", 1) == []
    assert scan_line('api_key = "x9Kq2mZ7pL4w"', "a.py", 1)


def test_inline_allow_suppresses():
    assert scan_line("x = AKIAIOSFODNN7EXAMPLE  # leakhound:allow", "a.py", 1) == []


def test_no_entropy_flag():
    assert scan_line('api_key = "x9Kq2mZ7pL4w"', "a.py", 1, use_entropy=False) == []


def test_db_url_password():
    f = scan_line("postgres://user:hunter2pass@db:5432/app", "a.yml", 1)
    assert any(x.rule == "db-url-with-password" for x in f)
