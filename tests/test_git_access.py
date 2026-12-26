"""What --ref and pr-diff say when Git is missing or refuses the repository.

Git refuses a repository that another user owns, which is what a checkout
mounted into a container looks like. The scan must say so, and must go on
once the caller names the path in safe.directory.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app

GROUP = 'resource "aws_security_group" "web" {}\n'
OPEN_GROUP = """
resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""
# The line the README shows for a checkout mounted at /repo.
REFUSAL = "Git refuses the repository at '/repo' because it is owned by another user."
COMMANDS = {
    "pr-diff": lambda repo, out: ["pr-diff", "--repo", repo, "--base-ref", "HEAD~1"]
    + ["--out", out],
    "scan": lambda repo, out: ["scan", "--path", repo, "--ref", "HEAD", "--out", out],
}


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    if not shutil.which("git"):
        pytest.skip("git executable not found")
    # The settings of the machine must not decide what Git trusts here.
    settings = tmp_path / "gitconfig"
    settings.write_text("", encoding="utf-8")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(settings))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init")
    _git(path, "config", "user.email", "test@example.com")
    _git(path, "config", "user.name", "BoundaryDiff Test")
    for message, contents in (("base", GROUP), ("open ssh", OPEN_GROUP)):
        (path / "main.tf").write_text(contents, encoding="utf-8", newline="\n")
        _git(path, "add", "--all")
        _git(path, "commit", "-m", message)
    return path


def _owned_by_another_user(monkeypatch):
    """Make Git treat every repository as one that another user owns. Git
    reads this variable in its released builds."""
    monkeypatch.setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")


def _run(command, repo, out):
    return CliRunner().invoke(app, COMMANDS[command](str(repo), str(out)))


@pytest.mark.parametrize("command", COMMANDS)
def test_missing_git_executable_is_named(tmp_path, monkeypatch, command):
    empty = tmp_path / "bin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    result = _run(command, tmp_path, tmp_path / "out")
    assert result.exit_code == 1
    assert "Git executable 'git' not found in PATH" in result.output
    assert "No such file" not in result.output
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("command", COMMANDS)
def test_repository_of_another_user_is_refused_with_the_reason(
    repo, tmp_path, monkeypatch, command
):
    _owned_by_another_user(monkeypatch)
    result = _run(command, repo, tmp_path / "out")
    assert result.exit_code == 1
    assert REFUSAL.replace("/repo", str(repo)) in result.output
    assert "safe.directory" in result.output
    assert "not a git repository" not in result.output.lower()
    assert not (tmp_path / "out").exists()


def test_readme_quotes_the_refusal_as_it_is_printed():
    readme = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")
    assert REFUSAL in readme


@pytest.mark.parametrize("command", COMMANDS)
def test_repository_named_in_safe_directory_is_read(
    repo, tmp_path, monkeypatch, command
):
    _owned_by_another_user(monkeypatch)
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "safe.directory")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", repo.as_posix())
    out = tmp_path / "out"
    result = _run(command, repo, out)
    assert result.exit_code == 0, result.output
    if command == "pr-diff":
        diff = json.loads((out / "diff.json").read_text(encoding="utf-8"))
        assert len(diff["added_edges"]) == 1
    else:
        assert (out / "boundaries.json").is_file()


@pytest.mark.parametrize("command", COMMANDS)
def test_another_path_in_safe_directory_does_not_admit_the_repository(
    repo, tmp_path, monkeypatch, command
):
    _owned_by_another_user(monkeypatch)
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "safe.directory")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", (tmp_path / "other").as_posix())
    result = _run(command, repo, tmp_path / "out")
    assert result.exit_code == 1
    assert "is owned by another user" in result.output


@pytest.mark.parametrize("command", COMMANDS)
def test_directory_that_is_no_repository_is_still_called_that(repo, tmp_path, command):
    plain = tmp_path / "plain"
    plain.mkdir()
    result = _run(command, plain, tmp_path / "out")
    assert result.exit_code == 1
    assert "not a git repository" in result.output.lower()
    assert "another user" not in result.output
