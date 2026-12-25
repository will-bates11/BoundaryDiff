"""Exposure of a Terraform load balancer, in source and plan mode.

An internet-facing balancer is public exposure, and an internal one is
private exposure from the network around it.
"""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.model.boundary import EdgeType, ExposureState, NodeType
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan

EXAMPLE_POLICY = Path(__file__).resolve().parents[1] / "examples" / "policy.yaml"


def _source_graph(tmp_path, body, resource_type="aws_lb"):
    (tmp_path / "main.tf").write_text(
        f'resource "{resource_type}" "api" {{\n  name = "api"\n{body}}}\n',
        encoding="utf-8",
    )
    return parse_terraform_files(str(tmp_path))


def _plan_graph(tmp_path, values, change=None):
    plan = {
        "format_version": "1.2",
        "complete": True,
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_lb.api",
                        "mode": "managed",
                        "type": "aws_lb",
                        "name": "api",
                        "values": values,
                    }
                ]
            }
        },
        "resource_changes": [
            {"address": "aws_lb.api", "change": change or {"actions": ["create"]}}
        ],
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), encoding="utf-8")
    return parse_terraform_plan(path)


def _exposure(graph):
    """Exposure of the relationship that reaches the load balancer, if any."""
    edges = [
        edge
        for edge in graph.edges
        if edge.to_node in ("endpoint:aws_lb:api", "endpoint:aws_alb:api")
    ]
    assert len(edges) <= 1
    if not edges:
        return None
    (edge,) = edges
    private = edge.exposure.state == ExposureState.PRIVATE
    assert edge.from_node == ("endpoint:private" if private else "endpoint:public")
    assert edge.type == EdgeType.CROSSES_BOUNDARY
    return edge.exposure.state


def _assert_private(graph):
    """The balancer is reached from the private network and from nowhere else."""
    assert _exposure(graph) == ExposureState.PRIVATE
    assert _gap_codes(graph) == []
    nodes = {node.id: node for node in graph.nodes}
    assert sorted(nodes) == ["endpoint:aws_lb:api", "endpoint:private"]
    assert nodes["endpoint:private"].type == NodeType.ENDPOINT
    assert nodes["endpoint:private"].name == "private"
    (edge,) = graph.edges
    assert edge.reason == "Load balancer is internal"
    assert edge.exposure.basis == "Terraform load balancer scheme internal"
    assert edge.evidence == nodes["endpoint:aws_lb:api"].evidence
    assert edge.evidence


def _gap_codes(graph):
    return sorted({gap.code for gap in graph.coverage.gaps})


@pytest.mark.parametrize(
    "body",
    [
        "  internal = false\n",
        # The provider default for an unset internal argument is internet-facing.
        "",
        '  internal           = false\n  load_balancer_type = "network"\n',
        # Only a literal gateway type rules out an internet-facing scheme.
        "  internal           = false\n  load_balancer_type = var.kind\n",
    ],
)
def test_source_internet_facing_load_balancer_is_public(tmp_path, body):
    graph = _source_graph(tmp_path, body)
    assert _exposure(graph) == ExposureState.PUBLIC
    assert _gap_codes(graph) == []
    assert "endpoint:public" in {node.id for node in graph.nodes}


@pytest.mark.parametrize(
    "body",
    [
        "  internal = true\n",
        # A Gateway Load Balancer has no scheme and is never internet-facing.
        '  load_balancer_type = "gateway"\n',
    ],
)
def test_source_internal_load_balancer_is_private_exposure(tmp_path, body):
    _assert_private(_source_graph(tmp_path, body))


@pytest.mark.parametrize(
    "body",
    [
        "  internal = var.internal\n",
        "  internal = local.private ? true : false\n",
        '  internal = "false"\n',
    ],
)
def test_source_unresolved_scheme_is_unknown_and_a_coverage_gap(tmp_path, body):
    graph = _source_graph(tmp_path, body)
    assert _exposure(graph) == ExposureState.UNKNOWN
    assert _gap_codes(graph) == ["terraform.load_balancer_scheme_unresolved"]


def test_source_aws_alb_alias_is_modeled(tmp_path):
    graph = _source_graph(tmp_path, "  internal = false\n", "aws_alb")
    assert _exposure(graph) == ExposureState.PUBLIC


def test_plan_internet_facing_load_balancer_is_public(tmp_path):
    graph = _plan_graph(tmp_path, {"internal": False})
    assert _exposure(graph) == ExposureState.PUBLIC
    assert _gap_codes(graph) == []


@pytest.mark.parametrize(
    "values",
    [
        {"internal": True},
        {"internal": True, "load_balancer_type": "network"},
        # A Gateway Load Balancer has no scheme and is never internet-facing.
        {"load_balancer_type": "gateway"},
        {"internal": False, "load_balancer_type": "gateway"},
    ],
)
def test_plan_internal_load_balancer_is_private_exposure(tmp_path, values):
    _assert_private(_plan_graph(tmp_path, values))


@pytest.mark.parametrize(
    ("values", "change", "code"),
    [
        (
            {},
            {"actions": ["create"], "after_unknown": {"internal": True}},
            "terraform.plan_value_unavailable",
        ),
        ({}, None, "terraform.plan_value_unavailable"),
        ({"internal": "false"}, None, "terraform.plan_value_unmodeled"),
    ],
)
def test_plan_unresolved_scheme_is_unknown_and_a_coverage_gap(
    tmp_path, values, change, code
):
    graph = _plan_graph(tmp_path, values, change)
    assert _exposure(graph) == ExposureState.UNKNOWN
    assert _gap_codes(graph) == [code]


def _gate(tmp_path, base_body, head_body):
    runner = CliRunner()
    for side, body in (("base", base_body), ("head", head_body)):
        source = tmp_path / f"{side}-src"
        source.mkdir()
        if body is not None:
            (source / "main.tf").write_text(
                f'resource "aws_lb" "api" {{\n  name = "api"\n{body}}}\n',
                encoding="utf-8",
            )
        else:
            (source / "main.tf").write_text("# no resources\n", encoding="utf-8")
        scan = runner.invoke(
            app, ["scan", "--path", str(source), "--out", str(tmp_path / side)]
        )
        assert scan.exit_code == 0, scan.output
    out = tmp_path / "diff"
    diff = runner.invoke(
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
    assert diff.exit_code == 0, diff.output
    return runner.invoke(
        app,
        [
            "policy",
            "--diff",
            str(out / "diff.json"),
            "--policy",
            str(EXAMPLE_POLICY),
            "--base-snapshot",
            str(tmp_path / "base" / "boundaries.json"),
            "--head-snapshot",
            str(tmp_path / "head" / "boundaries.json"),
        ],
    )


@pytest.mark.parametrize("base_body", ["  internal = true\n", None])
def test_example_policy_blocks_a_load_balancer_that_becomes_public(tmp_path, base_body):
    result = _gate(tmp_path, base_body, "  internal = false\n")
    assert result.exit_code == 1, result.output
    assert "New public ingress: endpoint:public -> endpoint:aws_lb:api" in result.output
    assert "rule no_new_public_ingress" in result.output


def test_example_policy_blocks_an_unresolved_load_balancer_scheme(tmp_path):
    result = _gate(tmp_path, "  internal = true\n", "  internal = var.internal\n")
    assert result.exit_code == 1, result.output
    assert (
        "Unknown ingress exposure: endpoint:public -> endpoint:aws_lb:api"
        in result.output
    )


def test_example_policy_allows_a_new_internal_load_balancer(tmp_path):
    result = _gate(tmp_path, None, "  internal = true\n")
    assert result.exit_code == 0, result.output


def test_example_policy_allows_a_load_balancer_that_becomes_internal(tmp_path):
    result = _gate(tmp_path, "  internal = false\n", "  internal = true\n")
    assert result.exit_code == 0, result.output


def _diff(tmp_path, base_body, head_body):
    _gate(tmp_path, base_body, head_body)
    return json.loads((tmp_path / "diff" / "diff.json").read_text(encoding="utf-8"))


def test_new_internal_load_balancer_is_a_private_relationship_in_the_diff(tmp_path):
    diff = _diff(tmp_path, None, "  internal = true\n")

    assert sorted(node["id"] for node in diff["added_nodes"]) == [
        "endpoint:aws_lb:api",
        "endpoint:private",
    ]
    (edge,) = diff["added_edges"]
    assert (edge["from_node"], edge["to_node"]) == (
        "endpoint:private",
        "endpoint:aws_lb:api",
    )
    assert edge["exposure"] == {
        "state": "private",
        "basis": "Terraform load balancer scheme internal",
    }
    findings = {finding["id"]: finding for finding in diff["risk"]["findings"]}
    finding = findings["endpoint:private->endpoint:aws_lb:api:crosses_boundary"]
    assert (finding["score"], finding["severity"]) == (4, "medium")
    assert finding["signals"] == ["edge_type=crosses_boundary", "exposure=private"]
    node = findings["endpoint:private"]
    assert (node["score"], node["severity"]) == (3, "medium")
    assert "public_endpoint" not in node["signals"]


def test_load_balancer_that_becomes_public_leaves_the_private_network(tmp_path):
    diff = _diff(tmp_path, "  internal = true\n", "  internal = false\n")

    assert [
        (edge["from_node"], edge["exposure"]["state"]) for edge in diff["removed_edges"]
    ] == [("endpoint:private", "private")]
    assert [
        (edge["from_node"], edge["exposure"]["state"]) for edge in diff["added_edges"]
    ] == [("endpoint:public", "public")]
    assert "endpoint:private" in [node["id"] for node in diff["removed_nodes"]]
    assert "endpoint:public" in [node["id"] for node in diff["added_nodes"]]


def test_private_network_is_one_node_for_terraform_and_kubernetes(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "main.tf").write_text(
        'resource "aws_lb" "api" {\n  name = "api"\n  internal = true\n}\n',
        encoding="utf-8",
    )
    (source / "service.yaml").write_text(
        """\
apiVersion: v1
kind: Service
metadata:
  name: admin
  namespace: prod
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-scheme: internal
spec:
  type: LoadBalancer
  selector: {app: admin}
  ports: [{port: 443}]
""",
        encoding="utf-8",
    )
    out = tmp_path / "out"

    result = CliRunner().invoke(
        app, ["scan", "--path", str(source), "--out", str(out), "--require-complete"]
    )

    assert result.exit_code == 0, result.output
    snapshot = json.loads((out / "boundaries.json").read_text(encoding="utf-8"))
    assert sorted(node["id"] for node in snapshot["nodes"]) == [
        "endpoint:aws_lb:api",
        "endpoint:private",
        "workload:prod:admin",
    ]
    assert sorted(
        (edge["from_node"], edge["to_node"], edge["exposure"]["state"])
        for edge in snapshot["edges"]
    ) == [
        ("endpoint:private", "endpoint:aws_lb:api", "private"),
        ("endpoint:private", "workload:prod:admin", "private"),
    ]
    assert snapshot["coverage"]["gaps"] == []
