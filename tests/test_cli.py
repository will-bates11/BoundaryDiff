import json
import re
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

from boundarydiff.cli import app

runner = CliRunner()


def _write_boundaries(path, nodes, edges):
    payload = {
        "nodes": nodes,
        "edges": edges,
        "version": "1.0",
    }
    path.mkdir(parents=True, exist_ok=True)
    (path / "boundaries.json").write_text(json.dumps(payload), encoding="utf-8")


def _run_git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo)] + list(args),
        check=True,
        capture_output=True,
        text=True,
    )


def _init_git_repo(repo):
    if not shutil.which("git"):
        pytest.skip("git executable not found")
    _run_git(repo, "init")
    _run_git(repo, "config", "user.email", "test@example.com")
    _run_git(repo, "config", "user.name", "BoundaryDiff Test")


def test_scan_json_output(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()

    manifest = textwrap.dedent("""
        apiVersion: v1
        kind: Service
        metadata:
          name: my-service
          namespace: default
        spec:
          selector:
            app: my-app
          ports:
            - port: 80
        ---
        apiVersion: networking.k8s.io/v1
        kind: Ingress
        metadata:
          name: my-ingress
          namespace: default
        spec:
          rules:
          - host: example.com
            http:
              paths:
              - path: /
                pathType: Prefix
                backend:
                  service:
                    name: my-service
                    port:
                      number: 80
        """).strip()
    (repo / "manifest.yml").write_text(manifest, encoding="utf-8")

    out_dir = tmp_path / "scan_out"
    result = runner.invoke(
        app,
        [
            "scan",
            "--path",
            str(repo),
            "--out",
            str(out_dir),
            "--format",
            "json",
        ],
    )

    assert result.exit_code == 0, result.output
    assert (out_dir / "boundaries.json").exists()

    data = json.loads((out_dir / "boundaries.json").read_text(encoding="utf-8"))
    assert any(node["id"] == "endpoint:example.com" for node in data["nodes"])


def test_scan_invalid_format(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()

    result = runner.invoke(
        app,
        [
            "scan",
            "--path",
            str(repo),
            "--out",
            str(tmp_path / "scan_out"),
            "--format",
            "invalid",
        ],
    )

    assert result.exit_code != 0
    # On a hosted runner the message is styled, whatever it is written to.
    assert "Invalid value for '--format'" in re.sub(
        r"\x1b\[[0-9;]*m", "", result.output
    )


def test_diff_writes_outputs(tmp_path):
    base_dir = tmp_path / "base"
    head_dir = tmp_path / "head"
    out_dir = tmp_path / "diff"

    _write_boundaries(base_dir, nodes=[], edges=[])
    _write_boundaries(
        head_dir,
        nodes=[
            {
                "id": "endpoint:public",
                "type": "endpoint",
                "name": "public",
                "metadata": None,
            }
        ],
        edges=[],
    )

    result = runner.invoke(
        app,
        [
            "diff",
            "--base",
            str(base_dir),
            "--head",
            str(head_dir),
            "--out",
            str(out_dir),
        ],
    )

    assert result.exit_code == 0, result.output
    assert (out_dir / "diff.json").exists()
    assert (out_dir / "diff.md").exists()

    diff_payload = json.loads((out_dir / "diff.json").read_text(encoding="utf-8"))
    assert len(diff_payload["added_nodes"]) == 1
    assert "risk" in diff_payload
    assert "summary" in diff_payload["risk"]


def test_policy_violation_exit_code_and_message(tmp_path):
    diff_file = tmp_path / "diff.json"
    policy_file = tmp_path / "policy.yaml"

    diff_file.write_text(
        json.dumps(
            {
                "added_nodes": [],
                "removed_nodes": [],
                "added_edges": [
                    {
                        "from_node": "endpoint:public",
                        "to_node": "workload:default:backend",
                        "type": "crosses_boundary",
                        "evidence": [],
                        "from_boundary": None,
                        "to_boundary": None,
                        "reason": "public test",
                    }
                ],
                "removed_edges": [],
            }
        ),
        encoding="utf-8",
    )
    policy_file.write_text(
        textwrap.dedent("""
            rules:
              - type: no_new_public_ingress
            """).strip(),
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["policy", "--diff", str(diff_file), "--policy", str(policy_file)],
    )

    assert result.exit_code == 1
    assert "Violation [HIGH" in result.output or "Violation [CRITICAL" in result.output
    assert "New public ingress" in result.output
    assert "Error checking policy" not in result.output


def test_policy_success(tmp_path):
    diff_file = tmp_path / "diff.json"
    policy_file = tmp_path / "policy.yaml"

    diff_file.write_text(
        json.dumps(
            {
                "added_nodes": [],
                "removed_nodes": [],
                "added_edges": [],
                "removed_edges": [],
            }
        ),
        encoding="utf-8",
    )
    policy_file.write_text(
        textwrap.dedent("""
            rules:
              - type: no_new_public_ingress
            """).strip(),
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["policy", "--diff", str(diff_file), "--policy", str(policy_file)],
    )

    assert result.exit_code == 0, result.output
    assert "No policy violations" in result.output
    assert "risk score=" in result.output


def test_scan_ref_uses_git_ref(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)

    manifest_v1 = textwrap.dedent("""
        apiVersion: v1
        kind: Service
        metadata:
          name: app
          namespace: default
        spec:
          selector:
            app: app
          ports:
            - port: 80
        ---
        apiVersion: networking.k8s.io/v1
        kind: Ingress
        metadata:
          name: app-ing
          namespace: default
        spec:
          rules:
          - host: old.example.com
            http:
              paths:
              - path: /
                pathType: Prefix
                backend:
                  service:
                    name: app
                    port:
                      number: 80
        """).strip()
    manifest_path = repo / "k8s.yaml"
    manifest_path.write_text(manifest_v1, encoding="utf-8")
    _run_git(repo, "add", "k8s.yaml")
    _run_git(repo, "commit", "-m", "initial manifest")

    manifest_v2 = manifest_v1.replace("old.example.com", "new.example.com")
    manifest_path.write_text(manifest_v2, encoding="utf-8")

    out_dir = tmp_path / "scan_out"
    result = runner.invoke(
        app,
        [
            "scan",
            "--path",
            str(repo),
            "--ref",
            "HEAD",
            "--out",
            str(out_dir),
            "--format",
            "json",
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads((out_dir / "boundaries.json").read_text(encoding="utf-8"))
    node_ids = {node["id"] for node in payload["nodes"]}
    assert "endpoint:old.example.com" in node_ids
    assert "endpoint:new.example.com" not in node_ids


def test_pr_diff_command(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)

    base_manifest = textwrap.dedent("""
        apiVersion: v1
        kind: Service
        metadata:
          name: app
          namespace: default
        spec:
          selector:
            app: app
          ports:
            - port: 80
        """).strip()
    manifest_path = repo / "k8s.yaml"
    manifest_path.write_text(base_manifest, encoding="utf-8")
    _run_git(repo, "add", "k8s.yaml")
    _run_git(repo, "commit", "-m", "base")

    head_manifest = textwrap.dedent("""
        apiVersion: v1
        kind: Service
        metadata:
          name: app
          namespace: default
        spec:
          selector:
            app: app
          ports:
            - port: 80
        ---
        apiVersion: networking.k8s.io/v1
        kind: Ingress
        metadata:
          name: app-ing
          namespace: default
        spec:
          rules:
          - host: pr.example.com
            http:
              paths:
              - path: /
                pathType: Prefix
                backend:
                  service:
                    name: app
                    port:
                      number: 80
        """).strip()
    manifest_path.write_text(head_manifest, encoding="utf-8")
    _run_git(repo, "add", "k8s.yaml")
    _run_git(repo, "commit", "-m", "head")

    out_dir = tmp_path / "pr_diff_out"
    result = runner.invoke(
        app,
        [
            "pr-diff",
            "--repo",
            str(repo),
            "--base-ref",
            "HEAD~1",
            "--head-ref",
            "HEAD",
            "--out",
            str(out_dir),
        ],
    )

    assert result.exit_code == 0, result.output
    diff_payload = json.loads((out_dir / "diff.json").read_text(encoding="utf-8"))
    assert len(diff_payload["added_edges"]) >= 1
    assert "risk" in diff_payload


def test_version_option_reports_the_installed_version():
    from importlib.metadata import version

    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == f"boundarydiff {version('boundarydiff')}"


def test_explain_reports_an_empty_diff(tmp_path):
    base = tmp_path / "base"
    _write_boundaries(base, [], [])
    out = tmp_path / "diff"
    assert (
        runner.invoke(
            app, ["diff", "--base", str(base), "--head", str(base), "--out", str(out)]
        ).exit_code
        == 0
    )
    result = runner.invoke(app, ["explain", "--diff", str(out / "diff.json")])
    assert result.exit_code == 0
    assert "No risk findings." in result.output


def test_readme_names_every_option():
    readme = (Path(__file__).parents[1] / "README.md").read_text(encoding="utf-8")
    commands = typer.main.get_command(app).commands
    options = {
        option
        for command in commands.values()
        for parameter in command.params
        for option in parameter.opts
        if option.startswith("--")
    }
    assert {"--path", "--format"} <= options
    assert not {
        option for option in options if not re.search(rf"{option}(?![\w-])", readme)
    }
