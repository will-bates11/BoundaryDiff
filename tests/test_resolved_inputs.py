import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.model.artifacts import read_graph
from boundarydiff.parsers.terraform import parse_terraform_files

FIXTURES = Path(__file__).resolve().parent / "resolved_cases"
CORPUS = FIXTURES.parent / "drift_cases"


def run(*args, expected=0):
    result = CliRunner().invoke(app, list(map(str, args)))
    assert result.exit_code == expected, result.output
    return result.output


def test_plan_matches_source_relationships_and_retains_provenance(tmp_path):
    source = tmp_path / "source"
    plan = tmp_path / "plan"
    run("scan", "--path", CORPUS / "terraform-public/head", "--out", source)
    run(
        "scan",
        "--terraform-plan",
        FIXTURES / "source-equivalent.plan.json",
        "--require-complete",
        "--out",
        plan,
    )
    source_graph = read_graph(source / "boundaries.json")
    plan_graph = read_graph(plan / "boundaries.json")
    delta = compute_diff(source_graph, plan_graph)
    assert not any(
        (delta.added_nodes, delta.removed_nodes, delta.added_edges, delta.removed_edges)
    )
    assert source_graph.coverage.origins == ("terraform-source",)
    assert plan_graph.coverage.origins == ("terraform-plan",)
    assert plan_graph.edges[0].evidence[0].file == "source-equivalent.plan.json"


def test_plan_resolves_group_ids_across_modules_without_exporting_them(tmp_path):
    run(
        "scan",
        "--terraform-plan",
        FIXTURES / "scoped-groups.plan.json",
        "--require-complete",
        "--out",
        tmp_path,
    )
    artifact = tmp_path / "boundaries.json"
    assert "sg-fixture-" not in artifact.read_text(encoding="utf-8")
    (edge,) = read_graph(artifact).edges
    assert edge.from_node == "boundary:module.clients.aws_security_group.frontend"
    assert edge.to_node == "boundary:frontend"


def test_unknown_and_sensitive_plan_fields_mark_coverage(tmp_path):
    output = run(
        "scan",
        "--terraform-plan",
        FIXTURES / "unknown.plan.json",
        "--require-complete",
        "--out",
        tmp_path,
        expected=1,
    )
    assert "coverage is incomplete" in output
    artifact = tmp_path / "boundaries.json"
    assert "fixture-sensitive-value" not in artifact.read_text(encoding="utf-8")
    graph = read_graph(artifact)
    assert graph.edges == []
    assert {gap.resource for gap in graph.coverage.gaps} == {
        "aws_security_group.frontend",
        "aws_security_group.review",
    }


@pytest.mark.parametrize(
    "data,message",
    [
        ({"format_version": "2.0"}, "format_version 1.x"),
        ({"format_version": "1.0", "values": {"root_module": {}}}, "planned_values"),
    ],
)
def test_rejects_unsupported_plan_inputs(tmp_path, data, message):
    path = tmp_path / "input.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    out = tmp_path / "out"
    assert message in run("scan", "--terraform-plan", path, "--out", out, expected=1)
    assert not (out / "boundaries.json").exists()


@pytest.mark.parametrize("producer", ["helm", "kustomize"])
def test_rendered_yaml_matches_source_relationships(tmp_path, producer):
    fixture = CORPUS / "harmless-move/base/services.yaml"
    source = tmp_path / "source"
    rendered = tmp_path / "rendered"
    run("scan", "--path", fixture.parent, "--out", source)
    run(
        "scan",
        "--rendered-kubernetes",
        fixture,
        "--rendered-by",
        producer,
        "--require-complete",
        "--out",
        rendered,
    )
    delta = compute_diff(
        read_graph(source / "boundaries.json"),
        read_graph(rendered / "boundaries.json"),
    )
    assert not any(
        (delta.added_nodes, delta.removed_nodes, delta.added_edges, delta.removed_edges)
    )
    assert delta.head_coverage.origins == (f"kubernetes-rendered:{producer}",)


PROFILES = """
resource "aws_iam_role" "low" {
  name = "low"
}
resource "aws_iam_role" "admin" {
  name = "admin"
}
resource "aws_iam_instance_profile" "one" {
  name = "two"
  role = aws_iam_role.admin.name
}
resource "aws_iam_instance_profile" "two" {
  name = local.one
  role = aws_iam_role.low.name
}
resource "aws_iam_instance_profile" "unnamed" {
  role = aws_iam_role.low.name
}
resource "aws_iam_instance_profile" "same" {
  name = "same"
  role = aws_iam_role.low.name
}
resource "aws_iam_instance_profile" "again" {
  name = "same"
  role = aws_iam_role.admin.name
}
resource "aws_iam_instance_profile" "each" {
  for_each = toset(["a"])
  name     = "${each.key}-one"
  role     = aws_iam_role.admin.name
}
locals {
  one     = "one"
  profile = aws_iam_instance_profile.one.name
}
resource "aws_instance" "i" {
  iam_instance_profile = %s
}
"""


@pytest.mark.parametrize(
    ("written", "expected"),
    [
        ('"one"', "low"),
        ('"two"', "admin"),
        ("local.one", "low"),
        ("aws_iam_instance_profile.one.name", "admin"),
        ("aws_iam_instance_profile.one.id", "admin"),
        ("local.profile", "admin"),
        ("aws_iam_instance_profile.unnamed.name", "low"),
        # The label of a profile is no name.
        ('"unnamed"', None),
        ('"other"', None),
        ('"aws_iam_instance_profile.one"', None),
        ('"identity:iam_profile:one"', None),
        # AWS has one profile of a name, so this source shows two accounts.
        ('"same"', None),
        ('"${var.x}one"', None),
        # The same text is another value in another resource.
        ('"${each.key}-one"', None),
    ],
)
def test_instance_profile_is_known_by_its_name(tmp_path, written, expected):
    (tmp_path / "main.tf").write_text(PROFILES % written, encoding="utf-8")
    graph = parse_terraform_files(str(tmp_path))
    roles = [e.to_node for e in graph.edges if e.from_node == "workload:ec2:i"]
    assert roles == ([f"identity:iam_role:{expected}"] if expected else [])
    assert [gap.code for gap in graph.coverage.gaps] == (
        [] if expected else ["terraform.workload_role_unresolved"]
    )
