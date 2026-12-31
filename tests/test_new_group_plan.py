"""The inline rules of a security group that a plan creates.

The provider fills in ingress and egress where the configuration writes
neither, so in the plan of a new group they are unknown until apply. Nothing
grants a rule there. A dynamic block shows in the plan as a rule with unknown
fields, also while the number of its blocks is unknown.

resolved_cases/new-groups.plan.json was written by Terraform 1.17.3 with
version 6.75.0 of the AWS provider from the directory beside it, without an
account.
"""

import json
from pathlib import Path

import pytest

from boundarydiff.parsers.terraform_configuration import PlanConfiguration
from boundarydiff.parsers.terraform_plan import parse_terraform_plan

CASES = Path(__file__).resolve().parent / "resolved_cases"
PLAN = CASES / "new-groups.plan.json"
STACK = CASES / "new-groups"


def unknown(name, field):
    return (
        f"aws_security_group.{name}",
        "terraform.plan_value_unavailable",
        f"Planned field {field} is unknown or sensitive",
    )


GENERATED = unknown("generated", "egress")
ALL = sorted(
    [
        unknown("bare", "egress"),
        unknown("bare", "ingress"),
        GENERATED,
        unknown("generated", "ingress"),
        unknown("web", "egress"),
    ]
)


def gaps(graph):
    return sorted((gap.resource, gap.code, gap.message) for gap in graph.coverage.gaps)


def changed(tmp_path, change):
    """The plan with one thing in it changed."""
    data = json.loads(PLAN.read_text(encoding="utf-8"))
    change(data)
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def bare(items):
    (found,) = [item for item in items if item["address"] == "aws_security_group.bare"]
    return found


@pytest.mark.parametrize("directory", [None, STACK])
def test_only_generated_rules_are_a_gap(directory):
    graph = parse_terraform_plan(PLAN, directory and PlanConfiguration(directory))

    assert gaps(graph) == [GENERATED]
    assert [(edge.from_node, edge.to_node) for edge in graph.edges] == [
        ("endpoint:public", "boundary:web")
    ]


@pytest.mark.parametrize("directory", [None, STACK])
def test_group_that_exists_keeps_the_gap(tmp_path, directory):
    """The provider reads back the rules that it has."""

    def exists(data):
        for item in data["resource_changes"]:
            item["change"]["actions"] = ["update"]

    path = changed(tmp_path, exists)

    assert (
        gaps(parse_terraform_plan(path, directory and PlanConfiguration(directory)))
        == ALL
    )


def test_group_that_is_replaced_is_new(tmp_path):
    def replaced(data):
        for item in data["resource_changes"]:
            item["change"]["actions"] = ["delete", "create"]

    assert gaps(parse_terraform_plan(changed(tmp_path, replaced))) == [GENERATED]


def test_rules_that_are_written_and_unknown_stay_a_gap(tmp_path):
    def written(data):
        resource = bare(data["configuration"]["root_module"]["resources"])
        resource["expressions"]["egress"] = {"references": ["var.rules"]}

    assert gaps(parse_terraform_plan(changed(tmp_path, written))) == [
        unknown("bare", "egress"),
        GENERATED,
    ]


def test_rules_that_are_sensitive_stay_a_gap(tmp_path):
    def sensitive(data):
        change = bare(data["resource_changes"])["change"]
        change["after_sensitive"]["egress"] = True

    assert gaps(parse_terraform_plan(changed(tmp_path, sensitive))) == [
        unknown("bare", "egress"),
        GENERATED,
    ]


def test_plan_without_its_configuration_section_keeps_the_gap(tmp_path):
    path = changed(tmp_path, lambda data: data.pop("configuration"))

    assert gaps(parse_terraform_plan(path)) == ALL
