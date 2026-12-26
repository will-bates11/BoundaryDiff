"""The command takes its arguments as they are written, on every system.

On Windows the command launcher of click expands an argument before the
application reads it: a glob against the working directory, a leading `~`,
and a reference to an environment variable. An `--exclude` pattern is matched
by the scan itself, below the scan root, so an expanded one is another
exclusion than the one that was written. These tests start the command as a
process, because the in-process runner hands the arguments over directly and
never passes through the launcher.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import boundarydiff
from boundarydiff import cli

SERVICE = "kind: Service\nmetadata:\n  name: app\n"
TEMPLATE = "kind: Service\nmetadata:\n  name: {{ .Release.Name }}\n  {{- if x }}\n"


def _command(*arguments, cwd, env=None):
    """Run the command as `python -m` does, through `main()` and the launcher."""
    settings = dict(os.environ if env is None else env)
    # The package is found from any working directory, installed or not.
    package_root = str(Path(boundarydiff.__file__).resolve().parents[1])
    settings["PYTHONPATH"] = os.pathsep.join(
        [package_root, *filter(None, [settings.get("PYTHONPATH")])]
    )
    return subprocess.run(
        [sys.executable, "-m", "boundarydiff.cli", *arguments],
        cwd=cwd,
        env=settings,
        check=False,
        capture_output=True,
        text=True,
        timeout=120,
    )


def _coverage(out):
    graph = json.loads((out / "boundaries.json").read_text(encoding="utf-8"))
    return graph["coverage"]


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    (root / "a").mkdir(parents=True)
    (root / "svc.yaml").write_text(SERVICE, encoding="utf-8")
    (root / "a" / "one.tpl.yaml").write_text(TEMPLATE, encoding="utf-8")
    (root / "a" / "two.tpl.yaml").write_text(TEMPLATE, encoding="utf-8")
    return root


def test_pattern_that_matches_several_files_of_the_working_directory(repo, tmp_path):
    out = tmp_path / "out"
    result = _command(
        *("scan", "--path", ".", "--out", str(out), "--exclude", "a/*.tpl.yaml"),
        cwd=repo,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    coverage = _coverage(out)
    assert coverage["excluded"] == ["a/one.tpl.yaml", "a/two.tpl.yaml"]
    assert coverage["inputs"] == ["svc.yaml"]
    assert "2 paths excluded" in result.stdout


def test_pattern_that_matches_one_file_of_the_working_directory(repo, tmp_path):
    (repo / "a" / "two.tpl.yaml").unlink()
    out = tmp_path / "out"
    result = _command(
        *("scan", "--path", ".", "--out", str(out), "--exclude", "a/one.*"),
        cwd=repo,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert _coverage(out)["excluded"] == ["a/one.tpl.yaml"]


def test_pattern_is_not_replaced_by_a_file_of_another_directory(repo, tmp_path):
    # The scan root is not the working directory. One file there matches the
    # pattern, and the files the pattern names are below the scan root.
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "notes.yaml").write_text("not: scanned\n", encoding="utf-8")
    out = tmp_path / "out"
    result = _command(
        *("scan", "--path", str(repo), "--out", str(out), "--exclude", "**/*.yaml"),
        cwd=elsewhere,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    coverage = _coverage(out)
    assert coverage["excluded"] == ["a/one.tpl.yaml", "a/two.tpl.yaml", "svc.yaml"]
    assert coverage["inputs"] == []


def test_pattern_of_pr_diff_arrives_as_written(repo, tmp_path):
    if not shutil.which("git"):
        pytest.skip("git executable not found")

    def git(*arguments):
        subprocess.run(
            ["git", "-C", str(repo), *arguments], check=True, capture_output=True
        )

    git("init")
    git("config", "user.email", "test@example.com")
    git("config", "user.name", "BoundaryDiff Test")
    git("config", "core.autocrlf", "false")
    git("add", "--all")
    git("commit", "-m", "base")
    out = tmp_path / "diff"
    result = _command(
        *("pr-diff", "--repo", ".", "--base-ref", "HEAD", "--head-ref", "HEAD"),
        *("--out", str(out), "--exclude", "a/*.tpl.yaml"),
        cwd=repo,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    diff = json.loads((out / "diff.json").read_text(encoding="utf-8"))
    for side in ("base", "head"):
        assert diff["coverage"][side]["excluded"] == [
            "a/one.tpl.yaml",
            "a/two.tpl.yaml",
        ]


def test_name_with_a_variable_reference_is_taken_as_written(repo, tmp_path):
    # `$NAME` and `%NAME%` are ordinary characters of a file name.
    for name in ("$BOUNDARYDIFF_PROBE", "%BOUNDARYDIFF_PROBE%"):
        (repo / name).mkdir()
        (repo / name / "bad.yaml").write_text(TEMPLATE, encoding="utf-8")
    out = tmp_path / "out"
    result = _command(
        *("scan", "--path", ".", "--out", str(out), "--exclude", "a"),
        *("--exclude", "$BOUNDARYDIFF_PROBE", "--exclude", "%BOUNDARYDIFF_PROBE%"),
        cwd=repo,
        env={**os.environ, "BOUNDARYDIFF_PROBE": "a"},
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert _coverage(out)["excluded"] == [
        "$BOUNDARYDIFF_PROBE/",
        "%BOUNDARYDIFF_PROBE%/",
        "a/",
    ]


def test_name_that_starts_with_a_tilde_is_taken_as_written(repo, tmp_path):
    (repo / "~").mkdir()
    (repo / "~" / "bad.yaml").write_text(TEMPLATE, encoding="utf-8")
    out = tmp_path / "out"
    result = _command(
        *("scan", "--path", ".", "--out", str(out), "--exclude", "a"),
        *("--exclude", "~"),
        cwd=repo,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert _coverage(out)["excluded"] == ["a/", "~/"]


def test_entry_point_starts_the_application_without_argument_expansion(monkeypatch):
    # The expansion happens only on Windows. On every system the entry point
    # asks for none, so that a change to it is seen wherever the tests run.
    calls = []
    monkeypatch.setattr(
        cli, "app", lambda *args, **kwargs: calls.append((args, kwargs))
    )
    cli.main()
    assert calls == [((), {"windows_expand_args": False})]
