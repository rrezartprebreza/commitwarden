import pytest

from commitwarden.allow import is_ignored, load_ignores, looks_binary


@pytest.mark.parametrize("path", [
    "node_modules/x/index.js", "a/.venv/lib/x.py", "package-lock.json",
    "web/app.min.js", "img/logo.png", "sub/go.sum",
])
def test_default_skips(path):
    assert is_ignored(path, [])


@pytest.mark.parametrize("path", ["src/app.py", "build.gradle", ".env", "config/prod.yml"])
def test_scanned_by_default(path):
    assert not is_ignored(path, [])


@pytest.mark.parametrize("pats,path,ignored", [
    (["*.example"], "deep/dir/.env.example", True),       # basename glob anywhere
    (["fixtures/*"], "fixtures/keys.txt", True),
    (["fixtures/*"], "fixtures/nested/keys.txt", True),   # directory match covers contents
    (["fixtures/*"], "src/fixtures/keys.txt", False),     # "a/b" is rooted
    (["/secrets.txt"], "secrets.txt", True),
    (["/secrets.txt"], "sub/secrets.txt", False),
    (["samples/"], "docs/samples/a.txt", True),            # dir-only, any depth
    (["samples/"], "docs/samples", False),                 # a file named samples
    (["**/testdata/*"], "pkg/x/testdata/k.txt", True),
    (["*.txt", "!keep.txt"], "keep.txt", False),           # negation re-includes
    (["*.txt", "!keep.txt"], "drop.txt", True),
    (["!keep.txt", "*.txt"], "keep.txt", True),            # last match wins
    (["!vendor/"], "vendor/lib/creds.py", False),          # can re-include a default skip
])
def test_ignore_patterns(pats, path, ignored):
    assert is_ignored(path, pats) is ignored


def test_load_ignores_keeps_order_and_negation(tmp_path):
    (tmp_path / ".commitwardenignore").write_text("# comment\n\n*.txt\n  !keep.txt  \n")
    assert load_ignores(tmp_path) == ["*.txt", "!keep.txt"]


def test_load_ignores_missing(tmp_path):
    assert load_ignores(tmp_path) == []


def test_looks_binary():
    assert looks_binary(b"abc\x00def")
    assert not looks_binary("héllo".encode())
