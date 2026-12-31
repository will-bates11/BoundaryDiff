"""Policies that a plan takes off a role that exists.

The provider records on a role the policies that it had when it was last
read, and a plan carries that record on. It still lists a policy whose own
resource the same plan destroys.

resolved_cases/iam-detached.plan.json was written by Terraform 1.17.3 with
version 6.75.0 of the AWS provider from the directory beside it, against a
state written by hand. In that state the role app has the policies data and
pass from resources that the directory no longer holds, and ReadOnlyAccess
and by-hand from outside of the configuration.
"""

import json
from pathlib import Path

import pytest

from boundarydiff.parsers.terraform_configuration import PlanConfiguration
from boundarydiff.parsers.terraform_plan import parse_terraform_plan

CASES = Path(__file__).resolve().parent / "resolved_cases"
PLAN = CASES / "iam-detached.plan.json"
STACK = CASES / "iam-detached"

ARN = "arn:aws:iam::123456789012:policy/data"
OTHER = "arn:aws:iam::aws:policy/ReadOnlyAccess"
DOCUMENT = json.dumps(
    {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
)
ATTACHMENT = "aws_iam_role_policy_attachment"
INLINE = "aws_iam_role_policy"


def of_role(graph, role="identity:iam_role:app"):
    return sorted(edge.to_node for edge in graph.edges if edge.from_node == role)


# The plan that Terraform wrote.


def test_detached_policies_are_not_those_of_the_role():
    graph = parse_terraform_plan(PLAN, PlanConfiguration(STACK))

    assert of_role(graph) == [
        "boundary:iam_policy:ReadOnlyAccess",
        "boundary:iam_policy_inline:app:by-hand",
        "boundary:iam_policy_inline:by_id",
    ]
    assert graph.coverage.gaps == ()


def test_plan_alone_does_not_show_who_writes_an_inline_policy():
    """A dynamic block could have taken it over, so it stays."""
    assert of_role(parse_terraform_plan(PLAN)) == [
        "boundary:iam_policy:ReadOnlyAccess",
        "boundary:iam_policy_inline:app:by-hand",
        "boundary:iam_policy_inline:app:pass",
        "boundary:iam_policy_inline:by_id",
    ]


# One role and what the plan does to its policies.


def role(name="app", label="app", **written):
    return {
        "address": f"aws_iam_role.{label}",
        "type": "aws_iam_role",
        "name": label,
        "values": {
            "name": name,
            "managed_policy_arns": [ARN, OTHER],
            "inline_policy": [
                {"name": "pass", "policy": DOCUMENT},
                {"name": "by-hand", "policy": DOCUMENT},
            ],
        },
        "expressions": {"name": {"constant_value": name}} | written,
    }


def change(kind, before, actions=("delete",), label="gone", **more):
    return {
        "address": f"{kind}.{label}",
        "type": kind,
        "change": {"actions": list(actions), "before": before},
    } | more


def detached(role="app", arn=ARN, **options):
    return change(ATTACHMENT, {"role": role, "policy_arn": arn}, **options)


def removed(role="app", name="pass", **options):
    return change(INLINE, {"role": role, "name": name}, **options)


SOURCE = 'resource "aws_iam_role" "app" {\n  name = "app"\n%s}\n'


def scan(tmp_path, *changes, roles=None, source=SOURCE % ""):
    roles = [role()] if roles is None else roles
    document = {
        "format_version": "1.2",
        "planned_values": {
            "root_module": {
                "resources": [
                    {key: item[key] for key in ("address", "type", "name", "values")}
                    for item in roles
                ]
            }
        },
        "resource_changes": [
            *(
                {
                    "address": item["address"],
                    "type": item["type"],
                    "change": {"actions": ["no-op"], "before": item["values"]},
                }
                for item in roles
            ),
            *changes,
        ],
        "configuration": {
            "root_module": {
                "resources": [
                    {"address": item["address"], "expressions": item["expressions"]}
                    for item in roles
                ]
            }
        },
    }
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps(document), encoding="utf-8")
    (tmp_path / "stack").mkdir()
    (tmp_path / "stack/main.tf").write_text(source, encoding="utf-8")
    graph = parse_terraform_plan(plan, PlanConfiguration(tmp_path / "stack"))
    return graph


DATA = "boundary:iam_policy:data"
READ_ONLY = "boundary:iam_policy:ReadOnlyAccess"
PASS = "boundary:iam_policy_inline:app:pass"
BY_HAND = "boundary:iam_policy_inline:app:by-hand"
ALL = [READ_ONLY, DATA, BY_HAND, PASS]


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ([], ALL),
        ([detached()], [READ_ONLY, BY_HAND, PASS]),
        ([removed()], [READ_ONLY, DATA, BY_HAND]),
        ([detached(), removed()], [READ_ONLY, BY_HAND]),
        ([detached(role="other"), removed(role="other")], ALL),
        ([detached(arn=f"{ARN}-2"), removed(name="pass2")], ALL),
        ([removed(name="data"), detached(arn="pass")], ALL),
    ],
    ids=[
        "nothing",
        "managed",
        "inline",
        "both",
        "other role",
        "other policies",
        "names of the other kind",
    ],
)
def test_role_keeps_what_the_plan_does_not_take_off(tmp_path, changes, expected):
    graph = scan(tmp_path, *changes)

    assert of_role(graph) == expected
    assert {node.id for node in graph.nodes} == {*expected, "identity:iam_role:app"}


@pytest.mark.parametrize(
    "actions",
    [["no-op"], ["update"], ["delete", "create"], ["create", "delete"], ["forget"], []],
)
def test_policy_whose_resource_is_not_only_destroyed_stays(tmp_path, actions):
    """A resource that Terraform forgets leaves its policy on the role."""
    graph = scan(tmp_path, detached(actions=actions), removed(actions=actions))

    assert of_role(graph) == ALL


def test_deposed_object_of_a_replacement_takes_nothing_off(tmp_path):
    graph = scan(tmp_path, detached(deposed="a1b2"), removed(deposed="a1b2"))

    assert of_role(graph) == ALL


@pytest.mark.parametrize(
    "before", [None, [], {}, {"role": 7, "policy_arn": [ARN], "name": ["pass"]}]
)
def test_destroyed_resource_without_its_values_takes_nothing_off(tmp_path, before):
    changes = [change(ATTACHMENT, before), change(INLINE, before)]

    assert of_role(scan(tmp_path, *changes)) == ALL


def test_policy_that_the_role_writes_itself_stays(tmp_path):
    """It moved from its own resource into the arguments of the role."""
    written = role(
        managed_policy_arns={"references": ["aws_iam_policy.data.arn"]},
        inline_policy=[{"name": {"constant_value": "pass"}}],
    )

    assert of_role(scan(tmp_path, detached(), removed(), roles=[written])) == ALL


def test_inline_policy_that_moves_into_a_dynamic_block_stays(tmp_path):
    source = SOURCE % '  dynamic "inline_policy" {\n    for_each = ["pass"]\n  }\n'

    assert of_role(scan(tmp_path, detached(), removed(), source=source)) == [
        READ_ONLY,
        BY_HAND,
        PASS,
    ]


def test_inline_policy_of_a_role_that_the_directory_lacks_stays(tmp_path):
    source = SOURCE.replace('"app" {', '"other" {') % ""

    assert PASS in of_role(scan(tmp_path, removed(), source=source))


def test_policy_that_another_resource_attaches_is_still_related(tmp_path):
    """The resource was renamed. Its new name attaches the same policy."""
    renamed = {
        "address": f"{ATTACHMENT}.new",
        "type": ATTACHMENT,
        "name": "new",
        "values": {"role": "app", "policy_arn": ARN},
        "expressions": {"role": {}, "policy_arn": {}},
    }
    graph = scan(tmp_path, detached(), roles=[role(), renamed])

    (edge,) = [edge for edge in graph.edges if edge.to_node == DATA]
    assert [item.resource_name for item in edge.evidence] == [f"{ATTACHMENT}.new"]


def test_role_whose_name_the_plan_holds_twice_keeps_its_policies(tmp_path):
    """Two accounts can each have a role of that name."""
    graph = scan(tmp_path, detached(), removed(), roles=[role(), role(label="second")])

    assert DATA in of_role(graph)
    assert DATA in of_role(graph, "identity:iam_role:second")
    assert PASS in of_role(graph)


def test_role_that_is_named_like_a_destroyed_one_keeps_its_policies(tmp_path):
    gone = change("aws_iam_role", {"name": "app"}, label="second")

    assert of_role(scan(tmp_path, detached(), removed(), gone)) == ALL


def test_change_of_another_shape_takes_nothing_off(tmp_path):
    odd = detached() | {"type": ["aws_iam_role_policy_attachment"]}

    assert of_role(scan(tmp_path, odd)) == ALL


@pytest.mark.parametrize("name", [None, ["app"]])
def test_role_without_a_known_name_keeps_its_policies(tmp_path, name):
    unnamed = role()
    unnamed["values"]["name"] = name

    assert of_role(scan(tmp_path, detached(), removed(), roles=[unnamed])) == ALL
