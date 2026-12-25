"""Git ref scans must see exactly the committed content of the selected commit."""

import json
import shutil
import subprocess

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app

OPEN_GROUP = """
resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""


def _git(repo, *args, data=None):
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        input=data,
    ).stdout


@pytest.fixture
def repo(tmp_path):
    if not shutil.which("git"):
        pytest.skip("git executable not found")
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init")
    _git(path, "config", "user.email", "test@example.com")
    _git(path, "config", "user.name", "BoundaryDiff Test")
    _git(path, "config", "core.autocrlf", "false")
    return path


def _commit(repo, message, files):
    for name, contents in files.items():
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(contents, encoding="utf-8", newline="\n")
    _git(repo, "add", "--all")
    _git(repo, "commit", "-m", message)


@pytest.mark.parametrize(
    "attributes",
    ["infra/main.tf export-ignore\n", "infra export-ignore\n", "*.tf export-ignore\n"],
)
def test_export_ignore_cannot_hide_a_changed_file(repo, tmp_path, attributes):
    _commit(repo, "base", {"infra/main.tf": 'resource "aws_security_group" "web" {}\n'})
    _commit(
        repo,
        "open ssh and hide it",
        {"infra/main.tf": OPEN_GROUP, ".gitattributes": attributes},
    )
    out = tmp_path / "diff"
    result = CliRunner().invoke(
        app,
        ["pr-diff", "--repo", str(repo), "--base-ref", "HEAD~1", "--out", str(out)],
    )
    assert result.exit_code == 0, result.output
    diff = json.loads((out / "diff.json").read_text(encoding="utf-8"))
    assert [(edge["from_node"], edge["to_node"]) for edge in diff["added_edges"]] == [
        ("endpoint:public", "boundary:infra/web")
    ]
    assert diff["risk"]["summary"]["max_severity"] == "critical"


def test_snapshot_is_the_committed_bytes(repo, tmp_path):
    # export-subst and end-of-line attributes rewrite git archive output.
    manifest = "kind: Service\nmetadata:\n  name: $Format:%H$\n"
    _commit(
        repo,
        "attributes",
        {"svc.yaml": manifest, ".gitattributes": "*.yaml export-subst eol=crlf\n"},
    )
    out = tmp_path / "scan"
    result = CliRunner().invoke(
        app, ["scan", "--path", str(repo), "--ref", "HEAD", "--out", str(out)]
    )
    assert result.exit_code == 0, result.output
    graph = json.loads((out / "boundaries.json").read_text(encoding="utf-8"))
    assert [node["name"] for node in graph["nodes"]] == ["$Format:%H$"]


def test_symlink_entry_is_rejected(repo, tmp_path):
    _commit(repo, "base", {"svc.yaml": "kind: Service\nmetadata:\n  name: app\n"})
    # Record the link in the index directly so the test does not depend on
    # the platform allowing symlink creation.
    blob = _git(repo, "hash-object", "-w", "--stdin", data=b"svc.yaml").decode().strip()
    _git(repo, "update-index", "--add", "--cacheinfo", f"120000,{blob},link.yaml")
    _git(repo, "commit", "-m", "add link")
    out = tmp_path / "scan"
    result = CliRunner().invoke(
        app, ["scan", "--path", str(repo), "--ref", "HEAD", "--out", str(out)]
    )
    assert result.exit_code == 1
    assert "unsupported entry" in result.output
    assert not (out / "boundaries.json").exists()


def test_nested_paths_and_empty_files_are_exported(repo, tmp_path):
    _commit(
        repo,
        "nested",
        {
            "k8s/prod/svc.yaml": "kind: Service\nmetadata:\n  name: app\n",
            "k8s/prod/empty.yaml": "",
            "notes.txt": "not scanned\n",
        },
    )
    out = tmp_path / "scan"
    result = CliRunner().invoke(
        app, ["scan", "--path", str(repo), "--ref", "HEAD", "--out", str(out)]
    )
    assert result.exit_code == 0, result.output
    graph = json.loads((out / "boundaries.json").read_text(encoding="utf-8"))
    assert graph["coverage"]["inputs"] == ["k8s/prod/svc.yaml"]
