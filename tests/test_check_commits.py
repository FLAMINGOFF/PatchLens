import os
import subprocess
from pathlib import Path

import pytest

from scripts.check_commits import main

EXPECTED_NAME = "FLAMINGOFF"
EXPECTED_EMAIL = "117170753+FLAMINGOFF@users.noreply.github.com"
MESSAGE = "M0-01: Add repository skeleton"


def git(*args: str, **identity: str) -> None:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": EXPECTED_NAME,
        "GIT_AUTHOR_EMAIL": EXPECTED_EMAIL,
        "GIT_COMMITTER_NAME": EXPECTED_NAME,
        "GIT_COMMITTER_EMAIL": EXPECTED_EMAIL,
        **identity,
    }
    subprocess.run(
        [
            "git",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=.git/no-hooks",
            *args,
        ],
        env=env,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    git("init", "--quiet")
    git("commit", "--allow-empty", "-m", "Initial commit", GIT_COMMITTER_NAME="GitHub")
    git("update-ref", "refs/remotes/origin/main", "HEAD")


def test_accepts_valid_commit_on_top_of_legacy_history(
    repository: None, capsys: pytest.CaptureFixture[str]
) -> None:
    git("commit", "--allow-empty", "-m", MESSAGE)

    assert main([]) == 0
    assert "Commit policy passed" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("field", "value", "role"),
    [
        ("GIT_AUTHOR_NAME", "Another author", "author"),
        ("GIT_AUTHOR_EMAIL", "author@example.org", "author"),
        ("GIT_COMMITTER_NAME", "Another committer", "committer"),
        ("GIT_COMMITTER_EMAIL", "committer@example.org", "committer"),
    ],
)
def test_rejects_incorrect_identity(
    repository: None,
    capsys: pytest.CaptureFixture[str],
    field: str,
    value: str,
    role: str,
) -> None:
    git("commit", "--allow-empty", "-m", MESSAGE, **{field: value})

    assert main(["origin/main..HEAD"]) == 1
    error = capsys.readouterr().err
    assert f": {role} is " in error
    assert value in error


@pytest.mark.parametrize(
    ("attribution", "marker"),
    [
        ("Co-authored-by: Another Author <author@example.org>", "Co-authored-by"),
        ("signed-off-by: Another Author <author@example.org>", "Signed-off-by"),
        ("🤖 Generated with an automated tool", "Generated with"),
    ],
)
def test_detects_attribution_in_earlier_commit(
    repository: None, capsys: pytest.CaptureFixture[str], attribution: str, marker: str
) -> None:
    git("commit", "--allow-empty", "-m", MESSAGE, "-m", attribution)
    git("commit", "--allow-empty", "-m", "M0-01: Refine repository skeleton")

    assert main(["origin/main..HEAD"]) == 1
    assert f"commit message contains {marker}" in capsys.readouterr().err


def test_reports_invalid_range(
    repository: None, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["unknown-ref..HEAD"]) == 2
    assert "Unable to read commits" in capsys.readouterr().err
