"""An internet-facing load balancer is public exposure, in source and plan mode."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.model.boundary import EdgeType, ExposureState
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
    assert edge.from_node == "endpoint:public"
    assert edge.type == EdgeType.CROSSES_BOUNDARY
    return edge.exposure.state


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
def test_source_internal_load_balancer_has_no_public_relationship(tmp_path, body):
    graph = _source_graph(tmp_path, body)
    assert _exposure(graph) is None
    assert _gap_codes(graph) == []
    assert [node.id for node in graph.nodes] == ["endpoint:aws_lb:api"]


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


def test_plan_internal_load_balancer_has_no_public_relationship(tmp_path):
    graph = _plan_graph(tmp_path, {"internal": True})
    assert _exposure(graph) is None
    assert _gap_codes(graph) == []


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
