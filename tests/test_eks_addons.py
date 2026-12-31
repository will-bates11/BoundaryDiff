"""The IAM roles that an aws_eks_addon gives the service accounts of an add-on.

resolved_cases/eks-addons.plan.json was written by Terraform 1.17.3 with
version 6.75.0 of the AWS provider from the directory beside it, without an
account and with nothing applied.
"""

import json
from pathlib import Path

import pytest

from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_configuration import PlanConfiguration
from boundarydiff.parsers.terraform_plan import parse_terraform_plan

CASES = Path(__file__).resolve().parent / "resolved_cases"
PLAN = CASES / "eks-addons.plan.json"
STACK = CASES / "eks-addons"

ADDON = "aws_eks_addon"
OIDC = "EKS add-on assumes IAM role"
PODS = "EKS Pod Identity association"
UNRESOLVED = "terraform.workload_role_unresolved"
UNAVAILABLE = "terraform.plan_value_unavailable"
IN_BLOCK = "Planned field pod_identity_association.role_arn is unknown or sensitive"
SHARED = "arn:aws:iam::123456789012:role/shared"


def related(graph):
    return sorted((edge.from_node, edge.to_node, edge.reason) for edge in graph.edges)


def gaps(graph):
    return sorted((gap.code, gap.resource, gap.message) for gap in graph.coverage.gaps)


def addons(graph):
    return sorted(node.id for node in graph.nodes if ":eks_addon:" in node.id)


STATED = [
    ("workload:eks_addon:oidc", "identity:iam_role:cni", OIDC),
    ("workload:eks_addon:pods", "identity:iam_role:csi", PODS),
    ("workload:eks_addon:two", "identity:iam_role:cni", PODS),
    ("workload:eks_addon:two", "identity:iam_role:csi", PODS),
    ("workload:eks_addon:two", "identity:iam_role:shared", PODS),
]
NODES = [f"workload:eks_addon:{name}" for name in ("dynamic", "oidc", "pods", "two")]


def test_source():
    graph = parse_terraform_files(str(STACK))

    assert related(graph) == STATED
    assert addons(graph) == NODES
    # The trust policies are in a local, which is another gap.
    assert [resource for code, resource, _ in gaps(graph) if code == UNRESOLVED] == [
        "dynamic"
    ]


def test_plan():
    graph = parse_terraform_plan(PLAN)

    assert related(graph) == STATED
    assert addons(graph) == NODES
    # A plan does not show what a dynamic block refers to.
    assert gaps(graph) == [(UNAVAILABLE, f"{ADDON}.dynamic", IN_BLOCK)]
    assert graph.coverage.unmodeled_resources == 0


# Source scans.


def source(tmp_path, text):
    (tmp_path / "main.tf").write_text(
        'resource "aws_iam_role" "app" {\n  name = "app"\n}\n'
        f'resource "aws_eks_addon" "a" {{\n  cluster_name = "c"\n{text}\n}}\n',
        encoding="utf-8",
    )
    return parse_terraform_files(str(tmp_path))


@pytest.mark.parametrize(
    "text",
    [
        "",
        "  service_account_role_arn = null",
        '  dynamic "timeouts" {\n    for_each = [1]\n    content {}\n  }',
    ],
)
def test_addon_without_a_role_adds_nothing(tmp_path, text):
    graph = source(tmp_path, text)

    assert addons(graph) == []
    assert related(graph) == []
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


def test_both_arguments_of_one_addon(tmp_path):
    """Which of the two counts depends on what runs in the cluster."""
    graph = source(
        tmp_path,
        f'  service_account_role_arn = "{SHARED}"\n'
        '  pod_identity_association {\n    service_account = "s"\n'
        "    role_arn = aws_iam_role.app.arn\n  }",
    )

    assert related(graph) == [
        ("workload:eks_addon:a", "identity:iam_role:app", PODS),
        ("workload:eks_addon:a", "identity:iam_role:shared", OIDC),
    ]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "text",
    [
        "  service_account_role_arn = var.role",
        '  pod_identity_association {\n    service_account = "s"\n'
        "    role_arn = var.role\n  }",
    ],
)
def test_role_that_does_not_resolve_is_a_gap(tmp_path, text):
    graph = source(tmp_path, text)

    assert related(graph) == []
    assert [(code, resource) for code, resource, _ in gaps(graph)] == [
        (UNRESOLVED, "a")
    ]


def test_json_syntax(tmp_path):
    """One block can be an object there."""
    block = {"service_account": "s", "role_arn": SHARED}
    body = {ADDON: {"a": {"cluster_name": "c", "pod_identity_association": block}}}
    (tmp_path / "main.tf.json").write_text(json.dumps({"resource": body}))
    graph = parse_terraform_files(str(tmp_path))

    assert related(graph) == [
        ("workload:eks_addon:a", "identity:iam_role:shared", PODS)
    ]


# Plan scans.


def plan(tmp_path, blocks, unknown=None, sensitive=None, written=None, **values):
    resources = [
        ("aws_iam_role", name, {"name": name}, {"arn": True}, {}, {})
        for name in ("one", "two")
    ]
    marks = {} if unknown is None else {"pod_identity_association": unknown}
    hidden = {} if sensitive is None else {"pod_identity_association": sensitive}
    expressions = {} if written is None else {"pod_identity_association": written}
    values |= {"pod_identity_association": blocks}
    resources.append((ADDON, "a", values, marks, hidden, expressions))
    path = tmp_path / "plan.json"
    path.write_text(
        json.dumps(
            {
                "format_version": "1.2",
                "planned_values": {
                    "root_module": {
                        "resources": [
                            {
                                "address": f"{kind}.{name}",
                                "mode": "managed",
                                "type": kind,
                                "name": name,
                                "values": held,
                            }
                            for kind, name, held, *_ in resources
                        ]
                    }
                },
                "resource_changes": [
                    {
                        "address": f"{kind}.{name}",
                        "change": {
                            "actions": ["create"],
                            "after_unknown": marks,
                            "after_sensitive": hidden,
                        },
                    }
                    for kind, name, _, marks, hidden, _ in resources
                ],
                "configuration": {
                    "root_module": {
                        "resources": [
                            {"address": f"{kind}.{name}", "expressions": expressions}
                            for kind, name, *_, expressions in resources
                        ]
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    return parse_terraform_plan(path)


def block(role, account=None):
    named = (
        {"references": ["var.sa"]} if account is None else {"constant_value": account}
    )
    references = [f"aws_iam_role.{role}.arn", f"aws_iam_role.{role}"]
    return {"service_account": named, "role_arn": {"references": references}}


OPEN = {"role_arn": True}


def roles(graph):
    return [target.rpartition(":")[2] for _, target, _ in related(graph)]


def test_blocks_are_told_apart_by_the_service_account(tmp_path):
    """A plan has them in an order of its own."""
    graph = plan(
        tmp_path,
        [{"service_account": "x"}, {"service_account": "y", "role_arn": SHARED}],
        [OPEN, {}],
        written=[block("two", "y"), block("one", "x")],
    )

    assert roles(graph) == ["one", "shared"]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    ("written", "expected"),
    [
        ("aws_iam_role.one.arn", True),
        ('replace(aws_iam_role.one.arn, "a", "b")', False),
    ],
)
def test_text_around_the_role_of_a_block(tmp_path, written, expected):
    plan(tmp_path, [{"service_account": "s"}], [OPEN], written=[block("one", "s")])
    (tmp_path / "main.tf").write_text(
        f'resource "{ADDON}" "a" {{\n  pod_identity_association {{\n'
        f'    service_account = "s"\n    role_arn = {written}\n  }}\n}}\n',
        encoding="utf-8",
    )
    graph = parse_terraform_plan(tmp_path / "plan.json", PlanConfiguration(tmp_path))

    assert bool(roles(graph)) is expected
    assert [item[-1] for item in gaps(graph)] == ([] if expected else [IN_BLOCK])


def test_only_block_is_the_one_that_is_written(tmp_path):
    graph = plan(tmp_path, [{"service_account": "x"}], [OPEN], written=[block("one")])

    assert roles(graph) == ["one"]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "written",
    [
        None,
        [],
        [block("one", "other"), block("two", "y")],
        [block("one", "x"), block("two", "x")],
        [block("one"), block("two")],
        # A dynamic block, which the plan leaves out, writes the other one.
        [block("one")],
        "text",
        ["text"],
        [{"service_account": "text"}],
    ],
)
def test_block_that_is_not_clear_is_a_gap(tmp_path, written):
    graph = plan(
        tmp_path,
        [{"service_account": "x"}, {"service_account": "y", "role_arn": SHARED}],
        [OPEN, {}],
        written=written,
    )

    assert roles(graph) == ["shared"]
    assert gaps(graph) == [(UNAVAILABLE, f"{ADDON}.a", IN_BLOCK)]


def test_sensitive_role_is_not_followed(tmp_path):
    graph = plan(
        tmp_path,
        [{"service_account": "x", "role_arn": SHARED}],
        [{}],
        [{"role_arn": True}],
        written=[block("one", "x")],
    )

    assert related(graph) == []
    assert gaps(graph) == [(UNAVAILABLE, f"{ADDON}.a", IN_BLOCK)]


@pytest.mark.parametrize("marks", [{"unknown": True}, {"sensitive": True}])
def test_blocks_that_are_withheld_as_a_whole_are_a_gap(tmp_path, marks):
    graph = plan(tmp_path, None, **marks)

    assert related(graph) == []
    assert gaps(graph) == [
        (
            UNAVAILABLE,
            f"{ADDON}.a",
            "Planned field pod_identity_association is unknown or sensitive",
        )
    ]


@pytest.mark.parametrize("blocks", [None, []])
def test_planned_addon_without_a_role_adds_nothing(tmp_path, blocks):
    graph = plan(tmp_path, blocks, [], service_account_role_arn=None)

    assert addons(graph) == []
    assert gaps(graph) == []


def test_role_that_exists_is_found_by_its_arn(tmp_path):
    graph = plan(
        tmp_path,
        [{"service_account": "x", "role_arn": "arn:aws:iam::123456789012:role/one"}],
        [{}],
        service_account_role_arn=SHARED,
    )

    assert related(graph) == [
        ("workload:eks_addon:a", "identity:iam_role:one", PODS),
        ("workload:eks_addon:a", "identity:iam_role:shared", OIDC),
    ]
    assert gaps(graph) == []
