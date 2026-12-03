import json
import os
import subprocess
from pathlib import Path

import pytest

from fakes import AWS_KEY, GITHUB_PAT
from commitwarden.cli import EXIT_CLEAN, EXIT_ERROR, EXIT_FOUND, main


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """An empty git repo as cwd, isolated from the user's git config."""
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.chdir(tmp_path)
    git(tmp_path, "init", "-q")
    return tmp_path


def git(root, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                    "-c", "commit.gpgsign=false", *args], cwd=root, check=True,
                   capture_output=True)


def write(root, path, text):
    p = root / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


def run(capsys, *argv):
    code = main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


def run_json(capsys, *argv):
    code, out, _ = run(capsys, *argv, "--json")
    return code, json.loads(out)


def test_staged_finds_secret_and_never_prints_it(repo, capsys):
    write(repo, "app.py", f"a = 1\nkey = '{AWS_KEY}'\n")
    git(repo, "add", "app.py")
    code, out, err = run(capsys, "--staged")
    assert code == EXIT_FOUND
    assert "app.py:2  aws-access-key-id" in out
    assert AWS_KEY not in out + err


def test_staged_ignores_unstaged_changes(repo, capsys):
    write(repo, "app.py", "a = 1\n")
    git(repo, "add", "app.py")
    write(repo, "app.py", f"key = '{AWS_KEY}'\n")  # not staged
    assert run(capsys)[0] == EXIT_CLEAN


def test_clean_repo(repo, capsys):
    write(repo, "app.py", "print('hi')\n")
    git(repo, "add", "app.py")
    code, out, err = run(capsys)
    assert (code, out) == (EXIT_CLEAN, "")
    assert "clean" in err


def test_quiet_prints_nothing(repo, capsys):
    write(repo, "app.py", f"k = '{AWS_KEY}'\n")
    git(repo, "add", "app.py")
    assert run(capsys, "-q") == (EXIT_FOUND, "", "")


def test_json_output(repo, capsys):
    write(repo, "app.py", f"k = '{AWS_KEY}'\n")
    git(repo, "add", "app.py")
    code, data = run_json(capsys, "--staged")
    assert code == EXIT_FOUND
    assert data == [{"path": "app.py", "line": 1, "rule": "aws-access-key-id",
                     "secret": data[0]["secret"], "fingerprint": data[0]["fingerprint"]}]
    assert AWS_KEY not in json.dumps(data)


def test_non_ascii_and_spaced_paths(repo, capsys):
    write(repo, "dír with space/çfg.py", f"k = '{AWS_KEY}'\n")
    git(repo, "add", "-A")
    code, data = run_json(capsys, "--staged")
    assert code == EXIT_FOUND
    assert data[0]["path"] == "dír with space/çfg.py"
    assert run_json(capsys, "--all")[1][0]["path"] == "dír with space/çfg.py"


def test_commitwardenignore(repo, capsys):
    write(repo, ".commitwardenignore", "fixtures/*\n*.txt\n!keep.txt\n")
    write(repo, "fixtures/k.py", f"k = '{AWS_KEY}'\n")
    write(repo, "drop.txt", f"k = '{AWS_KEY}'\n")
    write(repo, "keep.txt", f"k = '{AWS_KEY}'\n")
    code, data = run_json(capsys, "--all")
    assert code == EXIT_FOUND
    assert [d["path"] for d in data] == ["keep.txt"]


def test_all_includes_untracked_but_not_gitignored(repo, capsys):
    write(repo, ".gitignore", "secret.env\n")
    write(repo, "secret.env", f"k = '{AWS_KEY}'\n")
    write(repo, "new.py", f"k = '{AWS_KEY}'\n")
    assert [d["path"] for d in run_json(capsys, "--all")[1]] == ["new.py"]


def test_all_skips_symlinks(repo, tmp_path_factory, capsys):
    outside = tmp_path_factory.mktemp("outside") / "creds"
    outside.write_text(f"k = '{AWS_KEY}'\n")
    (repo / "link").symlink_to(outside)
    assert run(capsys, "--all")[0] == EXIT_CLEAN


def test_binary_files_skipped(repo, capsys):
    (repo / "blob.bin").write_bytes(b"\x00\x01" + AWS_KEY.encode())
    assert run(capsys, "--all")[0] == EXIT_CLEAN


def test_line_numbers_count_only_newlines(repo, capsys):
    write(repo, "a.txt", f"one\fstill one still one\r\ntwo {AWS_KEY}\n")
    assert run_json(capsys, "--all")[1][0]["line"] == 2


def test_history_reports_line_and_commit(repo, capsys):
    write(repo, "app.py", "".join(f"line{i}\n" for i in range(1, 11)))
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "base")
    lines = [f"line{i}\n" for i in range(1, 11)]
    lines.insert(2, f"aws = '{AWS_KEY}'\n")       # becomes line 3
    lines.insert(8, f"gh = '{GITHUB_PAT}'\n")     # becomes line 9
    write(repo, "app.py", "".join(lines))
    git(repo, "commit", "-qam", "leak")
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True,
                         text=True, check=True).stdout.strip()

    code, data = run_json(capsys, "--history")
    assert code == EXIT_FOUND
    assert [(d["path"], d["line"], d["rule"], d["commit"]) for d in data] == [
        ("app.py", 3, "aws-access-key-id", sha),
        ("app.py", 9, "github-pat", sha),
    ]


def test_history_finds_secrets_that_were_later_removed(repo, capsys):
    write(repo, "app.py", f"k = '{AWS_KEY}'\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "leak")
    (repo / "app.py").unlink()
    git(repo, "commit", "-qam", "remove")
    assert run(capsys, "--all")[0] == EXIT_CLEAN
    assert run(capsys, "--history")[0] == EXIT_FOUND


def test_history_ignores_user_diff_config(repo, capsys):
    git(repo, "config", "diff.noprefix", "true")
    git(repo, "config", "diff.mnemonicPrefix", "true")
    write(repo, "app.py", f"k = '{AWS_KEY}'\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "leak")
    assert [d["path"] for d in run_json(capsys, "--history")[1]] == ["app.py"]


def test_history_max_commits(repo, capsys):
    write(repo, "a.py", f"k = '{AWS_KEY}'\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "leak")
    write(repo, "b.py", "x = 1\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "later")
    assert run(capsys, "--history", "--max-commits", "1")[0] == EXIT_CLEAN
    assert run(capsys, "--history", "--max-commits", "2")[0] == EXIT_FOUND


def test_history_on_empty_repo(repo, capsys):
    assert run(capsys, "--history")[0] == EXIT_CLEAN


@pytest.mark.parametrize("shape", ["findings", "fingerprints"])
def test_baseline_suppresses_known_findings(repo, capsys, shape):
    write(repo, "app.py", f"k = '{AWS_KEY}'\n")
    _, data = run_json(capsys, "--all")
    base = data if shape == "findings" else {"fingerprints": [d["fingerprint"] for d in data]}
    (repo / "baseline.json").write_text(json.dumps(base))
    assert run(capsys, "--all", "--baseline", "baseline.json")[0] == EXIT_CLEAN

    write(repo, "new.py", f"gh = '{GITHUB_PAT}'\n")  # a new secret still fails
    assert run(capsys, "--all", "--baseline", "baseline.json")[0] == EXIT_FOUND


@pytest.mark.parametrize("content", [None, "{not json", '"a string"', '{"other": 1}'])
def test_bad_baseline_is_an_error(repo, capsys, content):
    if content is not None:
        (repo / "baseline.json").write_text(content)
    code, out, err = run(capsys, "--all", "--baseline", "baseline.json")
    assert code == EXIT_ERROR
    assert "baseline" in err


def test_not_a_git_repo(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    code, _, err = run(capsys, "--all")
    assert code == EXIT_ERROR
    assert err.startswith("commitwarden: ")


def test_git_missing(repo, monkeypatch, capsys):
    monkeypatch.setenv("PATH", str(repo / "nowhere"))
    code, _, err = run(capsys, "--all")
    assert code == EXIT_ERROR
    assert "cannot run git" in err


@pytest.mark.parametrize("value", ["0", "-3", "abc"])
def test_max_commits_must_be_positive(repo, value):
    with pytest.raises(SystemExit) as exc:
        main(["--history", "--max-commits", value])
    assert exc.value.code == EXIT_ERROR


def test_version(capsys):
    from commitwarden import __version__
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"commitwarden {__version__}"
    # The installed version is the one in pyproject.toml (no tomllib on Python 3.10).
    pyproject = (Path(__file__).parents[1] / "pyproject.toml").read_text()
    assert f'version = "{__version__}"' in pyproject
