import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.model.boundary import BoundaryGraph, Edge, EdgeType, Node, NodeType
from boundarydiff.render.json import render_json


def test_policy_uses_unchanged_datastore_from_trusted_head(tmp_path):
    source = Node("workload:frontend", NodeType.WORKLOAD, "frontend")
    target = Node("workload:archive", NodeType.DATASTORE, "archive")
    nodes = [source, target]
    edge = Edge(source.id, target.id, EdgeType.CALLS, [])
    base = tmp_path / "base"
    head = tmp_path / "head"
    out = tmp_path / "out"
    base.mkdir()
    head.mkdir()
    render_json(BoundaryGraph(nodes, []), str(base))
    render_json(BoundaryGraph(nodes, [edge]), str(head))
    runner = CliRunner()
    generated = runner.invoke(
        app, ["diff", "--base", str(base), "--head", str(head), "--out", str(out)]
    )
    assert generated.exit_code == 0, generated.output
    assert "risk score=5" in generated.output

    policy = tmp_path / "policy.yml"
    policy.write_text(
        "rules: [{type: max_total_risk_score, threshold: 4}]\n",
        encoding="utf-8",
    )
    invocation = ["policy", "--diff", str(out / "diff.json"), "--policy", str(policy)]
    base_option = ["--base-snapshot", str(base / "boundaries.json")]
    head_option = ["--head-snapshot", str(head / "boundaries.json")]
    denied = runner.invoke(app, invocation + base_option + head_option)
    assert denied.exit_code == 1
    assert "Total risk score 5 exceeds threshold 4" in denied.output

    incomplete = runner.invoke(app, invocation + base_option)
    assert incomplete.exit_code == 1
    assert "Supply both" in incomplete.output

    mismatched = runner.invoke(
        app,
        invocation + base_option + ["--head-snapshot", str(base / "boundaries.json")],
    )
    assert mismatched.exit_code == 1
    assert "Diff added_edges does not match" in mismatched.output


def test_policy_report_keeps_unknown_exposure_warning(tmp_path):
    from boundarydiff.model.boundary import Evidence, Exposure, ExposureState

    endpoint = Node("endpoint:sample.test", NodeType.ENDPOINT, "sample.test")
    target = Node("workload:api", NodeType.WORKLOAD, "api")
    edge = Edge(
        endpoint.id,
        target.id,
        EdgeType.CALLS,
        [Evidence(file="example.yml", resource_name="ingress")],
        exposure=Exposure(ExposureState.UNKNOWN, "Controller class not resolved"),
    )
    base, head, out = (tmp_path / name for name in ("base", "head", "out"))
    base.mkdir()
    head.mkdir()
    render_json(BoundaryGraph([], []), str(base))
    render_json(BoundaryGraph([endpoint, target], [edge]), str(head))
    runner = CliRunner()
    assert (
        runner.invoke(
            app, ["diff", "--base", str(base), "--head", str(head), "--out", str(out)]
        ).exit_code
        == 0
    )
    policy = tmp_path / "policy.yml"
    policy.write_text(
        "rules: [{type: no_new_public_ingress, unknown_exposure: warn}]\n",
        encoding="utf-8",
    )
    report = out / "policy.md"
    with pytest.warns(UserWarning, match="Unknown ingress exposure"):
        result = runner.invoke(
            app,
            [
                "policy",
                "--diff",
                str(out / "diff.json"),
                "--policy",
                str(policy),
                "--report",
                str(report),
            ],
        )
    assert result.exit_code == 0, result.output
    rendered = report.read_text(encoding="utf-8")
    assert "Warning, rule `no_new_public_ingress`" in rendered
    assert "Source: example.yml (ingress)" in rendered


def test_review_pairs_before_and_after_relationship_evidence(tmp_path):
    from boundarydiff.model.boundary import Evidence

    nodes = [
        Node("workload:client", NodeType.WORKLOAD, "client"),
        Node("workload:api", NodeType.WORKLOAD, "api"),
    ]
    for side, port, line in (("base", 443, "21"), ("head", 8443, "34")):
        path = tmp_path / side
        path.mkdir()
        edge = Edge(
            nodes[0].id,
            nodes[1].id,
            EdgeType.CALLS,
            [
                Evidence(
                    file=f"{side}/route.yaml", line_range=line, resource_name="route"
                )
            ],
            reason=f"Ingress route to port {port}",
        )
        render_json(BoundaryGraph(nodes, [edge]), str(path))
    out = tmp_path / "diff"
    result = CliRunner().invoke(
        app,
        [
            "diff",
            "--base",
            str(tmp_path / "base"),
            "--head",
            str(tmp_path / "head"),
            "--out",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    review = (out / "diff.md").read_text(encoding="utf-8")
    assert "Modified workload:client -> workload:api (calls)" in review
    assert (
        "Before: workload:client -> workload:api (calls): Ingress route to port 443"
        in review
    )
    assert (
        "After: workload:client -> workload:api (calls): Ingress route to port 8443"
        in review
    )
    assert "Source: base/route.yaml:21 (route)" in review
    assert "Source: head/route.yaml:34 (route)" in review
