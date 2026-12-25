import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.model.artifacts import read_diff
from boundarydiff.model.boundary import BoundaryGraph, Edge, EdgeType, Evidence
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.policy.opa import check_policy_opa
from boundarydiff.policy.policy import check_policy
from boundarydiff.render.dot import render_dot

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


@pytest.mark.parametrize(
    ("extension", "contents"), [("yaml", "kind: ["), ("tf", "resource {")]
)
def test_scan_reports_invalid_local_input(tmp_path, extension, contents):
    source = tmp_path / "input"
    source.mkdir()
    (source / f"sample.{extension}").write_text(contents, encoding="utf-8")
    out = tmp_path / "output"
    result = CliRunner().invoke(app, ["scan", "--path", str(source), "--out", str(out)])
    assert result.exit_code == 1
    assert f"sample.{extension}" in result.output
    assert not (out / "boundaries.json").exists()


def test_scan_requires_directory(tmp_path):
    manifest = tmp_path / "local.yaml"
    manifest.write_text("kind: Service", encoding="utf-8")
    result = CliRunner().invoke(
        app, ["scan", "--path", str(manifest), "--out", str(tmp_path / "output")]
    )
    assert result.exit_code == 1
    assert "must be a directory" in result.output


@pytest.mark.parametrize(
    "contents",
    [
        "",
        "rules: []",
        "rules: [{type: unknown}]",
        "rules: [{type: max_total_risk_score, threshold: true}]",
        "rules: [{type: block_severity_at_or_above, severity: unsupported}]",
    ],
)
def test_policy_validation(tmp_path, contents):
    policy = tmp_path / "policy.yaml"
    policy.write_text(contents, encoding="utf-8")
    with pytest.raises(ValueError):
        check_policy(read_diff(_empty_diff()), str(policy))


def _empty_diff():
    return {
        "added_nodes": [],
        "removed_nodes": [],
        "added_edges": [],
        "removed_edges": [],
    }


def test_diff_record_collections_required():
    diff = _empty_diff()
    del diff["removed_nodes"]
    with pytest.raises(ValueError, match="removed_nodes"):
        read_diff(diff)


def test_ingress_port_edit_surfaces_with_stable_endpoints(tmp_path):
    manifest = tmp_path / "routes.yaml"
    bundled = (EXAMPLES / "k8s.yaml").read_text(encoding="utf-8")
    manifest.write_text(bundled, encoding="utf-8")
    base = parse_k8s_manifests(str(tmp_path))
    manifest.write_text(bundled.replace("number: 80", "number: 8080"), encoding="utf-8")
    head = parse_k8s_manifests(str(tmp_path))
    result = compute_diff(base, head)
    assert len(result.added_edges) == len(result.removed_edges) == 1
    assert result.added_edges[0].from_node == result.removed_edges[0].from_node
    assert "8080" in result.added_edges[0].reason


def test_security_group_port_range_edit_surfaces(tmp_path):
    manifest = tmp_path / "network.tf"
    bundled = (EXAMPLES / "main.tf").read_text(encoding="utf-8")
    manifest.write_text(bundled, encoding="utf-8")
    base = parse_terraform_files(str(tmp_path))
    assert "boundary:example" in {node.id for node in base.nodes}
    manifest.write_text(
        bundled.replace("to_port     = 80", "to_port     = 81"), encoding="utf-8"
    )
    head = parse_terraform_files(str(tmp_path))
    result = compute_diff(base, head)
    assert len(result.added_edges) == len(result.removed_edges) == 1
    assert "80-81" in result.added_edges[0].reason


def test_moving_source_evidence_is_not_semantic_drift(tmp_path):
    manifest = tmp_path / "original.yaml"
    manifest.write_bytes((EXAMPLES / "k8s.yaml").read_bytes())
    base = parse_k8s_manifests(str(tmp_path))
    manifest.rename(tmp_path / "moved.yaml")
    head = parse_k8s_manifests(str(tmp_path))
    assert not compute_diff(base, head).added_edges


def test_dot_keeps_parallel_relationships(tmp_path):
    graph = BoundaryGraph(
        [],
        [
            Edge("frontend", "backend", kind, [Evidence("example.yaml")])
            for kind in (EdgeType.CALLS, EdgeType.CROSSES_BOUNDARY)
        ],
    )
    render_dot(graph, str(tmp_path))
    dot = (tmp_path / "boundaries.dot").read_text(encoding="utf-8")
    assert dot.count('"frontend" -> "backend"') == 2


@pytest.mark.parametrize("messages", [[], ["Review required"]])
def test_opa_response_contract(tmp_path, monkeypatch, messages):
    from subprocess import CompletedProcess

    from boundarydiff.policy import opa

    policy = tmp_path / "example.rego"
    policy.write_text("package boundarydiff", encoding="utf-8")
    monkeypatch.setattr(opa.shutil, "which", lambda name: name)
    monkeypatch.setattr(
        opa.subprocess,
        "run",
        lambda *args, **kwargs: CompletedProcess(
            args, 0, json.dumps({"result": [{"expressions": [{"value": messages}]}]})
        ),
    )
    assert check_policy_opa(_empty_diff(), str(policy)) == messages


def test_network_policy_reports_incomplete_namespace_labels(tmp_path):
    manifest = tmp_path / "workloads.yaml"
    manifest.write_text(
        "kind: Service\nmetadata: {name: backend}\nspec: {selector: {app: backend}}\n"
        "---\nkind: NetworkPolicy\nmetadata: {name: example}\nspec:\n"
        "  podSelector: {matchLabels: {app: backend}}\n"
        "  ingress:\n    - from:\n        - namespaceSelector: {matchLabels: {team: platform}}\n",
        encoding="utf-8",
    )
    with pytest.warns(UserWarning, match="incomplete namespace or pod labels"):
        graph = parse_k8s_manifests(str(tmp_path))
    assert not graph.edges
