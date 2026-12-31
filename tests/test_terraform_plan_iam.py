"""IAM roles, policies, attachments and workload roles in a Terraform plan.

A plan holds the values that Terraform has resolved, so a role that reaches
its function through a module output or a variable is a plain name or ARN
there. What the plan leaves unknown until apply is a coverage gap, and
nothing is related through it.

The plans under resolved_cases were written by Terraform 1.17.3 with version
6.75.0 of the AWS provider, without an account. iam-wired.applied.plan.json
was planned against a state written by hand, in which the IAM resources of
the configuration exist with made-up ARNs and one role has policies that the
configuration does not attach.
"""

import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.model.artifacts import read_graph
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "tests" / "resolved_cases"

UNAVAILABLE = "terraform.plan_value_unavailable"
UNMODELED_VALUE = "terraform.plan_value_unmodeled"
WORKLOAD = "terraform.workload_role_unresolved"
ATTACHMENT = "terraform.iam_attachment_unresolved"
INLINE = "terraform.iam_inline_role_unresolved"
DOCUMENT = "terraform.iam_policy_unresolved"

ATTACHED = "IAM role policy attachment"
INLINE_POLICY = "IAM inline role policy"
PROFILE = "EC2 instance uses IAM instance profile"
LAMBDA = "Lambda function assumes IAM role"
TASK = "ECS task assumes IAM task role"
EXECUTION = "ECS task assumes IAM execution role"

ACCOUNT = "123456789012"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/app"
POLICY_ARN = f"arn:aws:iam::{ACCOUNT}:policy/data"


def document(action="s3:GetObject", **statement):
    statement = {"Action": action, "Effect": "Allow", "Resource": "*"} | statement
    return json.dumps({"Statement": [statement], "Version": "2012-10-17"})


TRUST = json.dumps(
    {
        "Statement": [
            {
                "Action": "sts:AssumeRole",
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
            }
        ]
    }
)

# Every argument that a resource gives is written as a reference, unless a
# test says what the configuration holds.
WRITTEN = object()


def planned(
    kind,
    name="x",
    values=None,
    *,
    unknown=None,
    sensitive=None,
    module=(),
    index=None,
    expressions=WRITTEN,
    actions=("create",),
):
    """One resource of a plan, with its masks and its configuration."""
    values = dict(values or {})
    unknown = dict(unknown or {})
    if expressions is WRITTEN:
        expressions = {field: {"references": ["var.x"]} for field in values | unknown}
    address = "".join(f"module.{call}." for call in module) + f"{kind}.{name}"
    if index is not None:
        address += f"[{json.dumps(index)}]"
    return {
        "address": address,
        "kind": kind,
        "name": name,
        "values": values,
        "unknown": unknown,
        "sensitive": dict(sensitive or {}),
        "module": tuple(module),
        "expressions": expressions,
        "actions": list(actions),
    }


def plan_document(resources, configuration=True):
    root = {"resources": [], "child_modules": []}
    written = {"resources": [], "module_calls": {}}
    changes = []
    for resource in resources:
        module, source, address = root, written, ""
        for call in resource["module"]:
            address = f"{address}.module.{call}".lstrip(".")
            for child in module["child_modules"]:
                if child["address"] == address:
                    break
            else:
                child = {"address": address, "resources": [], "child_modules": []}
                module["child_modules"].append(child)
            module = child
            source = source["module_calls"].setdefault(
                call.split("[")[0],
                {"module": {"resources": [], "module_calls": {}}},
            )["module"]
        module["resources"].append(
            {
                "address": resource["address"],
                "mode": "managed",
                "type": resource["kind"],
                "name": resource["name"],
                "values": resource["values"],
            }
        )
        changes.append(
            {
                "address": resource["address"],
                "change": {
                    "actions": resource["actions"],
                    "after_unknown": resource["unknown"],
                    "after_sensitive": resource["sensitive"],
                },
            }
        )
        declared = f"{resource['kind']}.{resource['name']}"
        if resource["expressions"] is not None and not any(
            item["address"] == declared for item in source["resources"]
        ):
            source["resources"].append(
                {
                    "address": declared,
                    "mode": "managed",
                    "type": resource["kind"],
                    "name": resource["name"],
                    "expressions": resource["expressions"],
                }
            )
    result = {
        "format_version": "1.2",
        "planned_values": {"root_module": root},
        "resource_changes": changes,
    }
    if configuration:
        result["configuration"] = {"root_module": written}
    return result


def scan(tmp_path, *resources, configuration=True):
    path = tmp_path / "plan.json"
    path.write_text(
        json.dumps(plan_document(resources, configuration)), encoding="utf-8"
    )
    return parse_terraform_plan(path)


def role(name="app", values=None, **options):
    values = {"name": name, "assume_role_policy": TRUST} | (values or {})
    options.setdefault("expressions", {field: {} for field in values})
    return planned("aws_iam_role", name, values, **options)


def policy(name="data", values=None, **options):
    values = {"name": name, "policy": document("s3:*")} | (values or {})
    return planned("aws_iam_policy", name, values, **options)


def attachment(role_name="app", arn=ADMIN, name="x", **options):
    values = {"role": role_name, "policy_arn": arn}
    return planned("aws_iam_role_policy_attachment", name, values, **options)


def inline(role_name="app", name="x", values=None, **options):
    values = {"name": name, "role": role_name, "policy": document()} | (values or {})
    return planned("aws_iam_role_policy", name, values, **options)


def function(role_arn=ROLE_ARN, name="fn", **options):
    return planned("aws_lambda_function", name, {"role": role_arn}, **options)


def edges(graph):
    return sorted(
        (edge.from_node, edge.to_node, edge.type.value, edge.reason)
        for edge in graph.edges
    )


def gaps(graph):
    return sorted((gap.resource, gap.code, gap.message) for gap in graph.coverage.gaps)


def codes(graph):
    return sorted((gap.resource, gap.code) for gap in graph.coverage.gaps)


def ids(graph):
    return sorted(item.id for item in graph.nodes)


def node(graph, node_id):
    (found,) = [item for item in graph.nodes if item.id == node_id]
    return found


def unavailable(address, field):
    return (address, UNAVAILABLE, f"Planned field {field} is unknown or sensitive")


def run(*arguments, expected=0):
    result = CliRunner().invoke(app, [str(item) for item in arguments])
    assert result.exit_code == expected, result.output
    return result.output


# The plans that Terraform wrote.


def shape(graph):
    """The nodes and relationships of a scan, without what names its input.

    A source scan hashes a policy argument as it is written and a plan scan
    hashes the document, so the hash is left out.
    """
    nodes = {
        item.id: (
            item.type,
            item.name,
            {
                key: value
                for key, value in (item.metadata or {}).items()
                if key != "policy_sha256"
            },
        )
        for item in graph.nodes
    }
    return nodes, edges(graph)


def test_plan_of_a_literal_configuration_reads_as_its_source():
    source = parse_terraform_files(str(CASES / "iam-literal"))
    plan = parse_terraform_plan(CASES / "iam-literal.plan.json")

    assert shape(plan) == shape(source)
    assert len(plan.edges) == 11
    assert source.coverage.status == "complete"
    assert plan.coverage.status == "complete"
    assert plan.coverage.unmodeled_resources == 0


def test_plan_of_a_literal_configuration_carries_the_privilege_flags():
    plan = parse_terraform_plan(CASES / "iam-literal.plan.json")

    flags = {
        item.id: item.metadata["privileges"]
        for item in plan.nodes
        if "privileges" in (item.metadata or {})
    }
    assert flags == {
        "boundary:iam_policy:AdministratorAccess": ["aws_managed_admin"],
        "boundary:iam_policy:AmazonS3FullAccess": ["service_wildcard"],
        "boundary:iam_policy:data": ["service_wildcard"],
        "boundary:iam_policy_inline:ops:everything": ["all_actions"],
        "boundary:iam_policy_inline:pass": ["iam_escalation"],
        "identity:iam_role:ops": ["wildcard_principal"],
    }


MODULE_ROLE = "identity:iam_role:module.iam.aws_iam_role.app"
WIRED_NODES = [
    "boundary:iam_policy:AdministratorAccess",
    "boundary:iam_policy:data",
    "boundary:iam_policy_inline:inline",
    "boundary:iam_policy_inline:own:everything",
    "identity:iam_profile:host",
    "identity:iam_role:app",
    "identity:iam_role:aws_iam_role.each[0]",
    "identity:iam_role:aws_iam_role.each[1]",
    "identity:iam_role:external",
    MODULE_ROLE,
    "identity:iam_role:own",
    "workload:ec2:bare",
    "workload:ec2:host",
    "workload:ecs_task:task",
    "workload:lambda:external",
    "workload:lambda:module_role",
]
WIRED_EDGES = [
    ("identity:iam_role:app", "boundary:iam_policy_inline:inline", INLINE_POLICY),
    (MODULE_ROLE, "boundary:iam_policy:AdministratorAccess", ATTACHED),
    (
        "identity:iam_role:own",
        "boundary:iam_policy_inline:own:everything",
        INLINE_POLICY,
    ),
    ("workload:ec2:host", "identity:iam_role:app", PROFILE),
    ("workload:ecs_task:task", "identity:iam_role:app", TASK),
    ("workload:lambda:external", "identity:iam_role:external", LAMBDA),
]


def related(graph):
    return sorted((edge.from_node, edge.to_node, edge.reason) for edge in graph.edges)


def test_applied_plan_resolves_iam_through_a_module_output_and_a_variable(tmp_path):
    run(
        "scan",
        "--terraform-plan",
        CASES / "iam-wired.applied.plan.json",
        "--require-complete",
        "--out",
        tmp_path,
    )
    graph = read_graph(tmp_path / "boundaries.json")

    assert graph.coverage.gaps == ()
    assert graph.coverage.unmodeled_resources == 0
    assert related(graph) == sorted(
        [
            *WIRED_EDGES,
            # What the plan of a new stack gives by reference, or not at all.
            ("identity:iam_role:app", "boundary:iam_policy:data", ATTACHED),
            (
                "identity:iam_role:app",
                "boundary:iam_policy_inline:by_id",
                INLINE_POLICY,
            ),
            (
                "identity:iam_role:own",
                "boundary:iam_policy:AmazonS3FullAccess",
                ATTACHED,
            ),
            ("identity:iam_role:own", "boundary:iam_policy:data", ATTACHED),
            ("workload:ecs_task:task", "identity:iam_role:app", EXECUTION),
            ("workload:lambda:module_role", MODULE_ROLE, LAMBDA),
            # What the role has in the state and no resource attaches.
            ("identity:iam_role:app", "boundary:iam_policy:ReadOnlyAccess", ATTACHED),
            (
                "identity:iam_role:app",
                "boundary:iam_policy_inline:app:by-hand",
                INLINE_POLICY,
            ),
        ]
    )
    assert ids(graph) == sorted(
        [
            *WIRED_NODES,
            "boundary:iam_policy:AmazonS3FullAccess",
            "boundary:iam_policy:ReadOnlyAccess",
            "boundary:iam_policy_inline:app:by-hand",
            "boundary:iam_policy_inline:by_id",
        ]
    )


def test_applied_plan_names_a_role_that_a_variable_gives_and_the_plan_lacks():
    graph = parse_terraform_plan(CASES / "iam-wired.applied.plan.json")

    external = node(graph, "identity:iam_role:external")
    assert external.evidence == []
    assert external.metadata == {}
    assert node(graph, MODULE_ROLE).metadata["role_name"] == "module-app"


def test_inline_policy_that_the_state_and_a_resource_both_hold_is_one_node():
    graph = parse_terraform_plan(CASES / "iam-wired.applied.plan.json")

    # The state of the role lists the policy "pass" of aws_iam_role_policy.inline.
    assert "boundary:iam_policy_inline:app:pass" not in ids(graph)
    assert node(graph, "boundary:iam_policy_inline:inline").name == "pass"
    by_hand = node(graph, "boundary:iam_policy_inline:app:by-hand")
    assert by_hand.metadata["privileges"] == ["all_actions"]


def test_plan_of_a_new_stack_reports_the_list_that_it_does_not_show():
    graph = parse_terraform_plan(CASES / "iam-wired.plan.json")

    assert gaps(graph) == [
        (
            "aws_iam_role.own",
            UNAVAILABLE,
            "Planned field managed_policy_arns is unknown, and nothing shows that "
            "it lists only aws_iam_policy.data",
        )
    ]
    assert graph.coverage.status == "incomplete"


def test_plan_of_a_new_stack_relates_what_an_unknown_value_refers_to():
    graph = parse_terraform_plan(CASES / "iam-wired.plan.json")

    assert related(graph) == sorted(
        [
            *WIRED_EDGES,
            ("identity:iam_role:app", "boundary:iam_policy:data", ATTACHED),
            (
                "identity:iam_role:app",
                "boundary:iam_policy_inline:by_id",
                INLINE_POLICY,
            ),
            # AmazonS3FullAccess is in the list as well, and not in the plan.
            ("identity:iam_role:own", "boundary:iam_policy:data", ATTACHED),
            ("workload:ecs_task:task", "identity:iam_role:app", EXECUTION),
            ("workload:lambda:module_role", MODULE_ROLE, LAMBDA),
        ]
    )
    assert ids(graph) == sorted([*WIRED_NODES, "boundary:iam_policy_inline:by_id"])


def test_new_stack_is_refused_where_complete_coverage_is_required(tmp_path):
    output = run(
        "scan",
        "--terraform-plan",
        CASES / "iam-wired.plan.json",
        "--require-complete",
        "--out",
        tmp_path,
        expected=1,
    )

    assert "coverage is incomplete" in output


# Roles and policies.


def test_role_is_an_identity_with_its_trust_policy_and_its_name(tmp_path):
    graph = scan(tmp_path, role(values={"permissions_boundary": POLICY_ARN}))

    found = node(graph, "identity:iam_role:app")
    assert found.type.value == "identity"
    assert found.name == "app"
    assert found.metadata["role_name"] == "app"
    assert found.metadata["permissions_boundary"] == POLICY_ARN
    assert found.metadata["policy_statements"] == json.loads(TRUST)["Statement"]
    assert len(found.metadata["policy_sha256"]) == 64
    assert [(item.file, item.resource_name) for item in found.evidence] == [
        ("plan.json", "aws_iam_role.app")
    ]
    assert gaps(graph) == []


CI_ARN = f"arn:aws:iam::{ACCOUNT}:role/deploy/ci"


@pytest.mark.parametrize(
    "arn,trusted,related",
    [
        (CI_ARN, CI_ARN, True),
        # A role of another account can have the same name.
        (CI_ARN, CI_ARN.replace(ACCOUNT, "999999999999"), False),
        (CI_ARN, f"arn:aws:iam::{ACCOUNT}:root", False),
        (None, CI_ARN, False),
    ],
)
def test_trusted_role_is_found_by_its_arn(tmp_path, arn, trusted, related):
    trust = document("sts:AssumeRole", Principal={"AWS": [None, trusted, trusted]})
    values = {"arn": arn} if arn else {}
    graph = scan(
        tmp_path,
        role(values={"assume_role_policy": trust}),
        role("ci", values, unknown={} if arn else {"arn": True}),
    )

    assert edges(graph) == (
        [
            (
                "identity:iam_role:ci",
                "identity:iam_role:app",
                "assumes_identity",
                "IAM trust policy names the role",
            )
        ]
        if related
        else []
    )
    assert gaps(graph) == []


def test_principal_without_a_value_is_no_role(tmp_path):
    trust = document("sts:AssumeRole", Principal={"AWS": [None]})
    graph = scan(tmp_path, role("ci"), role(values={"assume_role_policy": trust}))

    assert edges(graph) == []


def test_role_that_trusts_itself_is_not_related(tmp_path):
    trust = document("sts:AssumeRole", Principal={"AWS": ROLE_ARN})
    graph = scan(tmp_path, role(values={"assume_role_policy": trust, "arn": ROLE_ARN}))

    assert edges(graph) == []


def test_role_that_anyone_can_assume_is_flagged(tmp_path):
    trust = document("sts:AssumeRole", Principal={"AWS": "*"})
    graph = scan(tmp_path, role(values={"assume_role_policy": trust}))

    assert node(graph, "identity:iam_role:app").metadata["privileges"] == [
        "wildcard_principal"
    ]


@pytest.mark.parametrize(
    "options, node_id",
    [
        ({"module": ("iam",)}, "identity:iam_role:module.iam.aws_iam_role.app"),
        ({"index": 0}, "identity:iam_role:aws_iam_role.app[0]"),
        ({"index": "b.c"}, 'identity:iam_role:aws_iam_role.app["b.c"]'),
        (
            {"module": ('iam["k"]', "inner")},
            'identity:iam_role:module.iam["k"].module.inner.aws_iam_role.app',
        ),
    ],
    ids=["module", "count", "for_each", "nested module"],
)
def test_role_outside_the_root_or_of_several_is_named_by_its_address(
    tmp_path, options, node_id
):
    graph = scan(tmp_path, role(**options))

    assert ids(graph) == [node_id]
    assert node(graph, node_id).metadata["role_name"] == "app"


def test_role_whose_name_the_provider_generates_has_no_name_and_no_gap(tmp_path):
    generated = role(values={"name_prefix": "app-"}, unknown={"name": True})
    del generated["values"]["name"]
    graph = scan(tmp_path, generated)

    assert "role_name" not in node(graph, "identity:iam_role:app").metadata
    assert gaps(graph) == []


@pytest.mark.parametrize("mask", ["unknown", "sensitive"])
def test_trust_policy_that_the_plan_withholds_is_a_gap(tmp_path, mask):
    withheld = role(**{mask: {"assume_role_policy": True}})
    if mask == "unknown":
        del withheld["values"]["assume_role_policy"]
    graph = scan(tmp_path, withheld)

    found = node(graph, "identity:iam_role:app")
    assert "policy_statements" not in found.metadata
    assert "policy_sha256" not in found.metadata
    assert gaps(graph) == [unavailable("aws_iam_role.app", "assume_role_policy")]


def test_role_with_an_empty_trust_policy_has_no_statements_and_no_gap(tmp_path):
    # The provider plans a document without statements as an empty text.
    graph = scan(tmp_path, role(values={"assume_role_policy": ""}))

    assert node(graph, "identity:iam_role:app").metadata == {"role_name": "app"}
    assert gaps(graph) == []


def test_permissions_boundary_that_is_unknown_is_a_gap(tmp_path):
    graph = scan(tmp_path, role(unknown={"permissions_boundary": True}))

    assert "permissions_boundary" not in node(graph, "identity:iam_role:app").metadata
    assert gaps(graph) == [unavailable("aws_iam_role.app", "permissions_boundary")]


def test_role_without_a_permissions_boundary_records_none(tmp_path):
    graph = scan(tmp_path, role(values={"permissions_boundary": None}))

    assert "permissions_boundary" not in node(graph, "identity:iam_role:app").metadata
    assert gaps(graph) == []


def test_policy_is_a_boundary_with_its_statements_and_flags(tmp_path):
    graph = scan(tmp_path, policy())

    found = node(graph, "boundary:iam_policy:data")
    assert found.type.value == "boundary"
    assert found.name == "data"
    assert found.metadata["privileges"] == ["service_wildcard"]
    assert found.metadata["policy_statements"] == [
        {"Action": "s3:*", "Effect": "Allow", "Resource": "*"}
    ]
    assert [(item.file, item.resource_name) for item in found.evidence] == [
        ("plan.json", "aws_iam_policy.data")
    ]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "text",
    [
        "not a document",
        "[]",
        "${jsonencode({})}",
        "${data.aws_iam_policy_document.x.json}",
    ],
    ids=["text", "array", "function call", "reference"],
)
def test_policy_that_is_not_a_json_document_is_a_gap(tmp_path, text):
    graph = scan(tmp_path, policy(values={"policy": text}))

    assert "policy_statements" not in node(graph, "boundary:iam_policy:data").metadata
    assert gaps(graph) == [
        (
            "aws_iam_policy.data",
            DOCUMENT,
            "IAM policy document cannot be evaluated from the plan",
        )
    ]


def test_sensitive_policy_document_is_not_read(tmp_path):
    secret = document("secretsmanager:GetSecretValue")
    graph = scan(
        tmp_path, policy(sensitive={"policy": True}, values={"policy": secret})
    )

    assert node(graph, "boundary:iam_policy:data").metadata == {}
    assert gaps(graph) == [unavailable("aws_iam_policy.data", "policy")]


def test_iam_resources_are_not_counted_as_unmodeled(tmp_path):
    graph = scan(
        tmp_path,
        role(),
        policy(),
        attachment(),
        inline(),
        planned("aws_iam_instance_profile", "host", {"name": "host", "role": "app"}),
        planned("aws_instance", "host", {"iam_instance_profile": "host"}),
        function(),
        planned("aws_ecs_task_definition", "task", {"task_role_arn": ROLE_ARN}),
    )

    assert graph.coverage.unmodeled_resources == 0
    assert graph.coverage.status == "complete"


@pytest.mark.parametrize(
    "kind", ["aws_iam_user", "aws_iam_policy_attachment", "aws_iam_group_policy"]
)
def test_other_iam_type_is_still_outside_the_scope_of_a_plan(tmp_path, kind):
    graph = scan(tmp_path, planned(kind))

    assert codes(graph) == [(f"{kind}.x", "terraform.plan_resource_unmodeled")]
    assert graph.coverage.unmodeled_resources == 1
    assert graph.nodes == []


# Attachments.


def test_attachment_relates_a_role_of_the_plan_by_its_name(tmp_path):
    graph = scan(tmp_path, role("this", {"name": "app"}), attachment("app"))

    assert edges(graph) == [
        (
            "identity:iam_role:this",
            "boundary:iam_policy:AdministratorAccess",
            "crosses_boundary",
            ATTACHED,
        )
    ]
    managed = node(graph, "boundary:iam_policy:AdministratorAccess")
    assert managed.metadata == {"privileges": ["aws_managed_admin"]}
    assert managed.evidence == []
    assert "identity:iam_role:app" not in ids(graph)
    assert gaps(graph) == []


def test_attachment_carries_the_address_of_its_resource(tmp_path):
    graph = scan(tmp_path, role(), attachment(module=("iam",)))

    (edge,) = graph.edges
    assert [(item.file, item.resource_name) for item in edge.evidence] == [
        ("plan.json", "module.iam.aws_iam_role_policy_attachment.x")
    ]


@pytest.mark.parametrize(
    "planned_arn, expected",
    [
        (POLICY_ARN, "boundary:iam_policy:mine"),
        (None, "boundary:iam_policy:mine"),
        ("arn:aws:iam::999999999999:policy/data", "boundary:iam_policy:data"),
    ],
    ids=["same arn", "arn unknown", "arn of another account"],
)
def test_attachment_finds_a_policy_of_the_plan_by_its_arn(
    tmp_path, planned_arn, expected
):
    values = {"name": "data"} | ({"arn": planned_arn} if planned_arn else {})
    unknown = {} if planned_arn else {"arn": True}
    graph = scan(
        tmp_path,
        role(),
        policy("mine", values, unknown=unknown),
        attachment(arn=POLICY_ARN),
    )

    assert [(edge[0], edge[1]) for edge in edges(graph)] == [
        ("identity:iam_role:app", expected)
    ]
    assert gaps(graph) == []


def test_policy_that_is_found_by_its_arn_need_not_have_the_name(tmp_path):
    graph = scan(
        tmp_path,
        role(),
        policy("mine", {"name": "renamed", "arn": POLICY_ARN}),
        attachment(arn=POLICY_ARN),
    )

    assert [edge[1] for edge in edges(graph)] == ["boundary:iam_policy:mine"]


def test_aws_managed_policy_is_not_a_policy_of_the_plan_with_that_name(tmp_path):
    graph = scan(
        tmp_path,
        role(),
        policy("mine", {"name": "AdministratorAccess"}, unknown={"arn": True}),
        attachment(),
    )

    assert [edge[1] for edge in edges(graph)] == [
        "boundary:iam_policy:AdministratorAccess"
    ]
    assert node(graph, "boundary:iam_policy:AdministratorAccess").evidence == []
    assert gaps(graph) == []


def test_role_and_policy_that_the_plan_lacks_are_known_by_name(tmp_path):
    graph = scan(tmp_path, attachment("legacy", f"arn:aws:iam::{ACCOUNT}:policy/a/b"))

    assert edges(graph) == [
        (
            "identity:iam_role:legacy",
            "boundary:iam_policy:b",
            "crosses_boundary",
            ATTACHED,
        )
    ]
    assert node(graph, "identity:iam_role:legacy").evidence == []
    assert node(graph, "boundary:iam_policy:b").metadata == {"policy_not_in_scan": True}
    assert gaps(graph) == []


@pytest.mark.parametrize("field", ["role", "policy_arn"])
def test_attachment_with_an_unknown_end_relates_and_names_nothing(tmp_path, field):
    half = attachment("legacy", POLICY_ARN, unknown={field: True})
    del half["values"][field]
    graph = scan(tmp_path, half)

    assert graph.nodes == []
    assert graph.edges == []
    assert gaps(graph) == [unavailable("aws_iam_role_policy_attachment.x", field)]


@pytest.mark.parametrize("mask", ["unknown", "sensitive"])
def test_attachment_whose_ends_are_both_withheld_has_two_gaps(tmp_path, mask):
    graph = scan(tmp_path, attachment(**{mask: {"role": True, "policy_arn": True}}))

    assert graph.nodes == []
    assert gaps(graph) == [
        unavailable("aws_iam_role_policy_attachment.x", "policy_arn"),
        unavailable("aws_iam_role_policy_attachment.x", "role"),
    ]


def test_name_that_two_roles_of_the_plan_carry_is_not_resolved(tmp_path):
    graph = scan(
        tmp_path,
        role("one", {"name": "app"}),
        role("two", {"name": "app"}),
        attachment(),
    )

    assert graph.edges == []
    assert "boundary:iam_policy:AdministratorAccess" not in ids(graph)
    assert gaps(graph) == [
        (
            "aws_iam_role_policy_attachment.x",
            ATTACHMENT,
            "IAM policy attachment role is unresolved: "
            "2 roles of the plan are named app",
        )
    ]


def test_role_whose_arn_is_known_is_not_another_role_of_that_name(tmp_path):
    graph = scan(
        tmp_path,
        role("one", {"name": "app", "arn": ROLE_ARN}),
        role("two", {"name": "app", "arn": "arn:aws:iam::999999999999:role/app"}),
        function(),
    )

    assert edges(graph) == [
        ("workload:lambda:fn", "identity:iam_role:one", "assumes_identity", LAMBDA)
    ]
    assert gaps(graph) == []


def test_role_outside_the_plan_is_not_the_resource_that_has_its_node(tmp_path):
    # The resource aws_iam_role.app is the role "web", and the function runs
    # as a role "app" that the plan does not hold.
    graph = scan(tmp_path, role("app", {"name": "web"}), function())

    assert graph.edges == []
    assert gaps(graph) == [
        (
            "aws_lambda_function.fn",
            WORKLOAD,
            "Workload IAM role is unresolved: the role app is not in the plan "
            "and shares its node ID with a planned resource",
        )
    ]


@pytest.mark.parametrize("value", [7, ["app"], "", "arn:aws:iam::1:role/{x}"])
def test_attachment_role_that_names_nothing_is_a_gap(tmp_path, value):
    graph = scan(tmp_path, attachment(value))

    assert graph.nodes == []
    assert gaps(graph) == [
        (
            "aws_iam_role_policy_attachment.x",
            ATTACHMENT,
            "IAM policy attachment role is unresolved: the value names no role",
        )
    ]


def test_attachment_policy_that_names_nothing_is_a_gap(tmp_path):
    graph = scan(tmp_path, role(), attachment(arn=None))

    assert graph.edges == []
    assert gaps(graph) == [
        (
            "aws_iam_role_policy_attachment.x",
            ATTACHMENT,
            "IAM policy attachment policy is unresolved: the value names no policy",
        )
    ]


# Inline policies of their own resource.


def test_inline_policy_is_a_boundary_of_its_role(tmp_path):
    graph = scan(
        tmp_path,
        role(),
        inline(name="pass", values={"policy": document("iam:PassRole")}),
    )

    assert edges(graph) == [
        (
            "identity:iam_role:app",
            "boundary:iam_policy_inline:pass",
            "crosses_boundary",
            INLINE_POLICY,
        )
    ]
    found = node(graph, "boundary:iam_policy_inline:pass")
    assert found.name == "pass"
    assert found.metadata["privileges"] == ["iam_escalation"]
    assert [(item.file, item.resource_name) for item in found.evidence] == [
        ("plan.json", "aws_iam_role_policy.pass")
    ]
    assert gaps(graph) == []


def test_inline_policy_is_named_by_its_resource_and_not_by_its_argument(tmp_path):
    graph = scan(tmp_path, role(), inline(name="this", values={"name": "pass"}))

    found = node(graph, "boundary:iam_policy_inline:this")
    assert found.name == "pass"


def test_inline_policy_whose_name_the_provider_generates_keeps_its_label(tmp_path):
    generated = inline(name="this", unknown={"name": True})
    del generated["values"]["name"]
    graph = scan(tmp_path, role(), generated)

    assert node(graph, "boundary:iam_policy_inline:this").name == "this"
    assert gaps(graph) == []


def test_inline_policy_of_a_role_outside_the_plan_names_the_role(tmp_path):
    graph = scan(tmp_path, inline("legacy"))

    assert ids(graph) == ["boundary:iam_policy_inline:x", "identity:iam_role:legacy"]
    assert node(graph, "identity:iam_role:legacy").evidence == []
    assert edges(graph) == [
        (
            "identity:iam_role:legacy",
            "boundary:iam_policy_inline:x",
            "crosses_boundary",
            INLINE_POLICY,
        )
    ]
    assert gaps(graph) == []


def test_inline_policy_with_a_generated_name_does_not_stand_for_a_block(tmp_path):
    # The label of the resource is not the name of its policy.
    generated = inline(name="pass", unknown={"name": True})
    del generated["values"]["name"]
    graph = scan(
        tmp_path, blocks({"name": "pass", "policy": document("iam:*")}), generated
    )

    assert sorted(edge[1] for edge in edges(graph)) == [
        "boundary:iam_policy_inline:app:pass",
        "boundary:iam_policy_inline:pass",
    ]


def test_inline_policy_of_an_unknown_role_is_a_gap_and_no_node(tmp_path):
    unknown = inline(unknown={"role": True})
    del unknown["values"]["role"]
    graph = scan(tmp_path, role(), unknown)

    assert ids(graph) == ["identity:iam_role:app"]
    assert graph.edges == []
    assert gaps(graph) == [unavailable("aws_iam_role_policy.x", "role")]


def test_inline_policy_of_an_ambiguous_role_is_a_gap_and_no_node(tmp_path):
    graph = scan(
        tmp_path, role("one", {"name": "app"}), role("two", {"name": "app"}), inline()
    )

    assert "boundary:iam_policy_inline:x" not in ids(graph)
    assert gaps(graph) == [
        (
            "aws_iam_role_policy.x",
            INLINE,
            "Inline policy role is unresolved: 2 roles of the plan are named app",
        )
    ]


def test_inline_policy_with_an_unknown_document_is_related_without_it(tmp_path):
    unknown = inline(unknown={"policy": True})
    del unknown["values"]["policy"]
    graph = scan(tmp_path, role(), unknown)

    assert [edge[1] for edge in edges(graph)] == ["boundary:iam_policy_inline:x"]
    assert node(graph, "boundary:iam_policy_inline:x").metadata == {}
    assert gaps(graph) == [unavailable("aws_iam_role_policy.x", "policy")]


# The policies that a role names in its own arguments.


def managed(arns, **options):
    return role(values={"managed_policy_arns": arns}, **options)


def test_role_is_related_to_each_policy_of_its_own_argument(tmp_path):
    graph = scan(tmp_path, managed([ADMIN, POLICY_ARN]), policy())

    assert edges(graph) == [
        (
            "identity:iam_role:app",
            "boundary:iam_policy:AdministratorAccess",
            "crosses_boundary",
            ATTACHED,
        ),
        (
            "identity:iam_role:app",
            "boundary:iam_policy:data",
            "crosses_boundary",
            ATTACHED,
        ),
    ]
    assert [(item.file, item.resource_name) for item in graph.edges[0].evidence] == [
        ("plan.json", "aws_iam_role.app")
    ]
    assert gaps(graph) == []


def test_policy_of_the_argument_and_of_an_attachment_is_one_relationship(tmp_path):
    graph = scan(tmp_path, managed([ADMIN]), attachment())

    (edge,) = graph.edges
    assert [item.resource_name for item in edge.evidence] == [
        "aws_iam_role_policy_attachment.x"
    ]


UNKNOWN_LIST = {"managed_policy_arns": True}


@pytest.mark.parametrize(
    "expressions",
    [
        {"name": {"constant_value": "app"}},
        {"managed_policy_arns": {"constant_value": []}},
    ],
    ids=["not written", "written as empty"],
)
def test_policy_list_that_the_provider_computes_is_no_gap(tmp_path, expressions):
    graph = scan(tmp_path, role(unknown=UNKNOWN_LIST, expressions=expressions))

    assert gaps(graph) == []
    assert graph.edges == []


@pytest.mark.parametrize(
    "expressions",
    [
        {"managed_policy_arns": {"references": ["aws_iam_policy.data.arn"]}},
        {"managed_policy_arns": {}},
        {"managed_policy_arns": "constant_value"},
        {"managed_policy_arns": {"constant_value": [ADMIN]}},
        None,
    ],
    ids=[
        "reference",
        "expression",
        "not an expression",
        "written with entries",
        "resource not in it",
    ],
)
def test_policy_list_that_is_written_and_unknown_is_a_gap(tmp_path, expressions):
    graph = scan(tmp_path, role(unknown=UNKNOWN_LIST, expressions=expressions))

    assert gaps(graph) == [unavailable("aws_iam_role.app", "managed_policy_arns")]
    assert graph.edges == []


def test_policy_list_that_is_unknown_in_part_is_a_gap(tmp_path):
    graph = scan(
        tmp_path,
        role(
            values={"managed_policy_arns": [ADMIN]},
            unknown={"managed_policy_arns": [False, True]},
            expressions={},
        ),
    )

    assert graph.edges == []
    assert gaps(graph) == [unavailable("aws_iam_role.app", "managed_policy_arns")]


def test_policy_list_that_is_unknown_and_sensitive_is_a_gap(tmp_path):
    graph = scan(
        tmp_path,
        role(unknown=UNKNOWN_LIST, sensitive=UNKNOWN_LIST, expressions={}),
    )

    assert gaps(graph) == [unavailable("aws_iam_role.app", "managed_policy_arns")]


def test_unknown_policy_list_is_a_gap_in_a_plan_without_a_configuration(tmp_path):
    graph = scan(tmp_path, role(unknown=UNKNOWN_LIST), configuration=False)

    assert gaps(graph) == [unavailable("aws_iam_role.app", "managed_policy_arns")]


@pytest.mark.parametrize(
    "options",
    [
        {"module": ("iam",)},
        {"index": 1},
        {"module": ('iam["k"]', "inner"), "index": "a"},
    ],
    ids=["module", "count", "nested module"],
)
def test_configuration_of_a_role_is_found_by_its_module_and_name(tmp_path, options):
    computed = role(unknown=UNKNOWN_LIST, expressions={}, **options)
    written = role(
        "other",
        unknown=UNKNOWN_LIST,
        expressions={"managed_policy_arns": {"references": ["var.arns"]}},
        **options,
    )
    graph = scan(tmp_path, computed, written)

    assert gaps(graph) == [unavailable(written["address"], "managed_policy_arns")]


def test_role_of_a_module_is_not_read_by_the_configuration_of_the_root(tmp_path):
    # The root declares a role of the same name that writes no policy list.
    graph = scan(
        tmp_path,
        role(expressions={}),
        role(
            module=("iam",),
            unknown=UNKNOWN_LIST,
            expressions={"managed_policy_arns": {"references": ["var.arns"]}},
        ),
    )

    assert gaps(graph) == [
        unavailable("module.iam.aws_iam_role.app", "managed_policy_arns")
    ]


def test_sensitive_policy_list_is_a_gap_whatever_the_configuration(tmp_path):
    graph = scan(
        tmp_path,
        role(
            values={"managed_policy_arns": [ADMIN]},
            sensitive={"managed_policy_arns": True},
            expressions={},
        ),
    )

    assert graph.edges == []
    assert gaps(graph) == [unavailable("aws_iam_role.app", "managed_policy_arns")]


@pytest.mark.parametrize("value", ["arn", [7], [[ADMIN]], {"arn": ADMIN}])
def test_policy_list_of_another_shape_is_a_gap(tmp_path, value):
    graph = scan(tmp_path, managed(value))

    assert graph.edges == []
    assert gaps(graph) == [
        (
            "aws_iam_role.app",
            UNMODELED_VALUE,
            "Planned field managed_policy_arns is not a list of ARNs",
        )
    ]


def test_policy_of_the_argument_that_does_not_resolve_is_hashed_on_the_role(tmp_path):
    def scanned(directory, arn):
        directory.mkdir()
        return scan(
            directory,
            managed([ADMIN, arn]),
            policy("one", {"name": "data"}, unknown={"arn": True}),
            policy("two", {"name": "data"}, unknown={"arn": True}),
        )

    graph = scanned(tmp_path / "a", POLICY_ARN)
    other = scanned(tmp_path / "b", f"arn:aws:iam::{ACCOUNT}:policy/path/data")

    assert [edge[1] for edge in edges(graph)] == [
        "boundary:iam_policy:AdministratorAccess"
    ]
    assert gaps(graph) == [
        (
            "aws_iam_role.app",
            ATTACHMENT,
            "IAM policy attachment policy is unresolved: "
            "2 policies of the plan are named data",
        )
    ]
    recorded = node(graph, "identity:iam_role:app").metadata[
        "unmodeled_policies_sha256"
    ]
    # The hash of the unread entries under the name of their argument, as a
    # source scan forms it. Another form would make every such role of an
    # earlier artifact a modified one.
    assert recorded == (
        "11bad9bb920bfc42eef1afc15e6b71b7d4ea90e7d1fcaa815ac815d65e7c19db"
    )
    assert (
        node(other, "identity:iam_role:app").metadata["unmodeled_policies_sha256"]
        != recorded
    )


def test_role_whose_policies_all_resolve_has_no_such_hash(tmp_path):
    graph = scan(tmp_path, managed([ADMIN]))

    assert (
        "unmodeled_policies_sha256" not in node(graph, "identity:iam_role:app").metadata
    )


def blocks(*items, **options):
    return role(values={"inline_policy": list(items)}, **options)


def test_role_is_related_to_each_inline_policy_of_its_own_blocks(tmp_path):
    graph = scan(
        tmp_path,
        blocks(
            {"name": "everything", "policy": document("*")},
            {"name": "read", "policy": document()},
        ),
    )

    assert edges(graph) == [
        (
            "identity:iam_role:app",
            "boundary:iam_policy_inline:app:everything",
            "crosses_boundary",
            INLINE_POLICY,
        ),
        (
            "identity:iam_role:app",
            "boundary:iam_policy_inline:app:read",
            "crosses_boundary",
            INLINE_POLICY,
        ),
    ]
    found = node(graph, "boundary:iam_policy_inline:app:everything")
    assert found.name == "everything"
    assert found.metadata["privileges"] == ["all_actions"]
    assert [(item.file, item.resource_name) for item in found.evidence] == [
        ("plan.json", "aws_iam_role.app")
    ]
    assert gaps(graph) == []


def test_inline_policy_of_a_role_in_a_module_carries_the_address(tmp_path):
    graph = scan(tmp_path, blocks({"name": "a", "policy": document()}, module=("iam",)))

    assert "boundary:iam_policy_inline:module.iam.aws_iam_role.app:a" in ids(graph)


@pytest.mark.parametrize(
    "block",
    [{"name": "", "policy": ""}, {"name": None, "policy": None}, {}],
    ids=["empty texts", "nulls", "no fields"],
)
def test_empty_inline_policy_block_declares_no_policy(tmp_path, block):
    graph = scan(tmp_path, blocks(block))

    assert ids(graph) == ["identity:iam_role:app"]
    assert gaps(graph) == []


def test_inline_block_with_an_unknown_document_is_related_without_it(tmp_path):
    graph = scan(
        tmp_path,
        blocks(
            {"name": "bucket"},
            {"name": "known", "policy": document()},
            unknown={"inline_policy": [{"policy": True}, {}]},
        ),
    )

    assert [edge[1] for edge in edges(graph)] == [
        "boundary:iam_policy_inline:app:bucket",
        "boundary:iam_policy_inline:app:known",
    ]
    assert node(graph, "boundary:iam_policy_inline:app:bucket").metadata == {}
    assert "policy_statements" in (
        node(graph, "boundary:iam_policy_inline:app:known").metadata
    )
    assert gaps(graph) == [unavailable("aws_iam_role.app", "inline_policy.policy")]


def test_blocks_past_the_end_of_their_mask_are_read(tmp_path):
    graph = scan(
        tmp_path,
        blocks(
            {"name": "a", "policy": document()},
            {"name": "b", "policy": document()},
            unknown={"inline_policy": [{}]},
        ),
    )

    assert [edge[1] for edge in edges(graph)] == [
        "boundary:iam_policy_inline:app:a",
        "boundary:iam_policy_inline:app:b",
    ]
    assert gaps(graph) == []


def test_inline_block_with_an_unknown_name_is_a_gap_and_no_node(tmp_path):
    graph = scan(
        tmp_path,
        blocks(
            {"policy": document("*")},
            unknown={"inline_policy": [{"name": True}]},
        ),
    )

    assert ids(graph) == ["identity:iam_role:app"]
    assert gaps(graph) == [unavailable("aws_iam_role.app", "inline_policy.name")]


def test_inline_block_with_a_sensitive_document_is_not_read(tmp_path):
    graph = scan(
        tmp_path,
        blocks(
            {"name": "secret", "policy": document("*")},
            sensitive={"inline_policy": [{"policy": True}]},
        ),
    )

    assert node(graph, "boundary:iam_policy_inline:app:secret").metadata == {}
    assert gaps(graph) == [unavailable("aws_iam_role.app", "inline_policy.policy")]


def test_inline_block_with_a_document_and_no_name_is_a_gap(tmp_path):
    graph = scan(tmp_path, blocks({"name": "", "policy": document("*")}))

    assert ids(graph) == ["identity:iam_role:app"]
    assert gaps(graph) == [
        (
            "aws_iam_role.app",
            UNMODELED_VALUE,
            "Planned inline_policy block has a policy and no name",
        )
    ]


UNKNOWN_BLOCKS = {"inline_policy": True}


def test_inline_blocks_that_the_provider_computes_are_no_gap(tmp_path):
    graph = scan(tmp_path, role(unknown=UNKNOWN_BLOCKS, expressions={}))

    assert gaps(graph) == []


@pytest.mark.parametrize(
    "expressions",
    [{"inline_policy": [{"name": {"constant_value": "a"}, "policy": {}}]}, None],
    ids=["written", "resource not in the configuration"],
)
def test_inline_blocks_that_are_written_and_unknown_are_a_gap(tmp_path, expressions):
    graph = scan(tmp_path, role(unknown=UNKNOWN_BLOCKS, expressions=expressions))

    assert gaps(graph) == [unavailable("aws_iam_role.app", "inline_policy")]


@pytest.mark.parametrize("actions", [["update"], ["no-op"], []])
def test_inline_blocks_of_an_existing_role_that_are_unknown_are_a_gap(
    tmp_path, actions
):
    """The provider keeps what such a role has, so something writes them."""
    graph = scan(
        tmp_path, role(unknown=UNKNOWN_BLOCKS, expressions={}, actions=actions)
    )

    assert gaps(graph) == [unavailable("aws_iam_role.app", "inline_policy")]


@pytest.mark.parametrize("value", ["policy", [document()], {"name": "a"}])
def test_inline_blocks_of_another_shape_are_rejected(tmp_path, value):
    with pytest.raises(ValueError, match="role inline_policy must be an array"):
        scan(tmp_path, role(values={"inline_policy": value}))


def test_block_of_a_role_that_a_resource_also_declares_is_the_resource(tmp_path):
    graph = scan(
        tmp_path,
        blocks(
            {"name": "pass", "policy": document("iam:PassRole")},
            {"name": "other", "policy": document()},
        ),
        inline(name="this", values={"name": "pass"}),
    )

    assert [edge[1] for edge in edges(graph)] == [
        "boundary:iam_policy_inline:app:other",
        "boundary:iam_policy_inline:this",
    ]


def test_block_is_kept_beside_a_resource_of_that_name_on_another_role(tmp_path):
    graph = scan(
        tmp_path,
        blocks({"name": "pass", "policy": document()}),
        role("other"),
        inline("other", name="this", values={"name": "pass"}),
    )

    assert [edge[1] for edge in edges(graph)] == [
        "boundary:iam_policy_inline:app:pass",
        "boundary:iam_policy_inline:this",
    ]


# Workloads.


def profile(name="host", role_name="app", **options):
    values = {"name": name, "role": role_name}
    return planned("aws_iam_instance_profile", name, values, **options)


def instance(profile_name="host", name="host", **options):
    values = {} if profile_name is None else {"iam_instance_profile": profile_name}
    return planned("aws_instance", name, values, **options)


def test_function_assumes_the_role_of_its_arn(tmp_path):
    graph = scan(tmp_path, role(), function())

    assert edges(graph) == [
        ("workload:lambda:fn", "identity:iam_role:app", "assumes_identity", LAMBDA)
    ]
    found = node(graph, "workload:lambda:fn")
    assert found.type.value == "workload"
    assert found.name == "fn"
    assert [(item.file, item.resource_name) for item in graph.edges[0].evidence] == [
        ("plan.json", "aws_lambda_function.fn")
    ]
    assert gaps(graph) == []


def test_function_finds_its_role_by_the_arn_that_the_plan_holds(tmp_path):
    graph = scan(
        tmp_path, role("this", {"name": "renamed", "arn": ROLE_ARN}), function()
    )

    assert [edge[1] for edge in edges(graph)] == ["identity:iam_role:this"]


def test_function_with_a_role_in_a_path_is_known_by_the_name(tmp_path):
    graph = scan(tmp_path, function(f"arn:aws:iam::{ACCOUNT}:role/service/external"))

    assert [edge[1] for edge in edges(graph)] == ["identity:iam_role:external"]
    assert node(graph, "identity:iam_role:external").evidence == []


@pytest.mark.parametrize("mask", ["unknown", "sensitive"])
def test_function_whose_role_the_plan_withholds_is_a_gap(tmp_path, mask):
    graph = scan(tmp_path, role(), function(**{mask: {"role": True}}))

    assert graph.edges == []
    assert ids(graph) == ["identity:iam_role:app", "workload:lambda:fn"]
    assert gaps(graph) == [unavailable("aws_lambda_function.fn", "role")]


def test_sensitive_role_of_a_function_is_not_written_to_the_artifact(tmp_path):
    secret = f"arn:aws:iam::{ACCOUNT}:role/fixture-sensitive-role"
    path = tmp_path / "plan.json"
    path.write_text(
        json.dumps(plan_document([function(secret, sensitive={"role": True})])),
        encoding="utf-8",
    )
    run("scan", "--terraform-plan", path, "--out", tmp_path / "out")

    assert "fixture-sensitive-role" not in (
        (tmp_path / "out" / "boundaries.json").read_text(encoding="utf-8")
    )


@pytest.mark.parametrize("value", [None, ""])
def test_workload_without_a_role_has_no_relationship_and_no_gap(tmp_path, value):
    graph = scan(
        tmp_path,
        planned(
            "aws_ecs_task_definition",
            "task",
            {"task_role_arn": value, "execution_role_arn": value},
        ),
    )

    assert ids(graph) == ["workload:ecs_task:task"]
    assert graph.edges == []
    assert gaps(graph) == []


def test_task_assumes_its_task_role_and_its_execution_role(tmp_path):
    graph = scan(
        tmp_path,
        role(),
        role("ops"),
        planned(
            "aws_ecs_task_definition",
            "task",
            {
                "task_role_arn": ROLE_ARN,
                "execution_role_arn": f"arn:aws:iam::{ACCOUNT}:role/ops",
            },
        ),
    )

    assert edges(graph) == [
        ("workload:ecs_task:task", "identity:iam_role:app", "assumes_identity", TASK),
        (
            "workload:ecs_task:task",
            "identity:iam_role:ops",
            "assumes_identity",
            EXECUTION,
        ),
    ]


def test_task_with_one_role_for_both_has_a_relationship_for_each(tmp_path):
    graph = scan(
        tmp_path,
        role(),
        planned(
            "aws_ecs_task_definition",
            "task",
            {"task_role_arn": ROLE_ARN, "execution_role_arn": ROLE_ARN},
        ),
    )

    assert sorted(edge[3] for edge in edges(graph)) == [EXECUTION, TASK]


def test_task_with_an_unknown_execution_role_keeps_its_task_role(tmp_path):
    graph = scan(
        tmp_path,
        role(),
        planned(
            "aws_ecs_task_definition",
            "task",
            {"task_role_arn": ROLE_ARN},
            unknown={"execution_role_arn": True},
        ),
    )

    assert [edge[3] for edge in edges(graph)] == [TASK]
    assert gaps(graph) == [
        unavailable("aws_ecs_task_definition.task", "execution_role_arn")
    ]


def test_task_with_an_unknown_task_role_keeps_its_execution_role(tmp_path):
    graph = scan(
        tmp_path,
        role(),
        planned(
            "aws_ecs_task_definition",
            "task",
            {"execution_role_arn": ROLE_ARN},
            unknown={"task_role_arn": True},
        ),
    )

    assert [edge[3] for edge in edges(graph)] == [EXECUTION]
    assert gaps(graph) == [unavailable("aws_ecs_task_definition.task", "task_role_arn")]


def test_workload_role_that_names_nothing_is_a_gap(tmp_path):
    graph = scan(tmp_path, function(["app"]))

    assert graph.edges == []
    assert gaps(graph) == [
        (
            "aws_lambda_function.fn",
            WORKLOAD,
            "Workload IAM role is unresolved: the value names no role",
        )
    ]


def test_instance_assumes_the_role_of_its_profile(tmp_path):
    graph = scan(tmp_path, role(), profile("this"), instance("this"))

    assert edges(graph) == [
        ("workload:ec2:host", "identity:iam_role:app", "assumes_identity", PROFILE)
    ]
    found = node(graph, "identity:iam_profile:this")
    assert found.type.value == "identity"
    assert [(item.file, item.resource_name) for item in found.evidence] == [
        ("plan.json", "aws_iam_instance_profile.this")
    ]
    assert gaps(graph) == []


def test_profile_is_found_by_its_name_and_not_by_its_label(tmp_path):
    named = planned("aws_iam_instance_profile", "this", {"name": "host", "role": "app"})
    other = planned(
        "aws_iam_instance_profile", "host", {"name": "other", "role": "ops"}
    )
    graph = scan(tmp_path, role(), role("ops"), named, other, instance("host"))

    assert [edge[1] for edge in edges(graph)] == ["identity:iam_role:app"]


def test_profile_whose_role_the_plan_lacks_names_it(tmp_path):
    graph = scan(tmp_path, profile(role_name="legacy"), instance())

    assert [edge[1] for edge in edges(graph)] == ["identity:iam_role:legacy"]
    assert gaps(graph) == []


def test_instance_with_a_profile_outside_the_plan_is_a_gap(tmp_path):
    graph = scan(tmp_path, role(), instance("elsewhere"))

    assert graph.edges == []
    assert gaps(graph) == [
        (
            "aws_instance.host",
            WORKLOAD,
            "Workload IAM role is unresolved: "
            "the instance profile elsewhere is not in the plan",
        )
    ]


def test_instance_profile_that_is_no_name_is_a_gap(tmp_path):
    graph = scan(tmp_path, profile(), instance(["host"]))

    assert graph.edges == []
    assert gaps(graph) == [
        (
            "aws_instance.host",
            WORKLOAD,
            "Workload IAM role is unresolved: the value names no instance profile",
        )
    ]


def test_instance_with_a_profile_name_of_two_profiles_is_a_gap(tmp_path):
    graph = scan(
        tmp_path,
        role(),
        planned("aws_iam_instance_profile", "one", {"name": "host", "role": "app"}),
        planned("aws_iam_instance_profile", "two", {"name": "host", "role": "app"}),
        instance(),
    )

    assert graph.edges == []
    assert gaps(graph) == [
        (
            "aws_instance.host",
            WORKLOAD,
            "Workload IAM role is unresolved: "
            "2 instance profiles of the plan are named host",
        )
    ]


def test_instance_whose_profile_has_an_unknown_role_is_a_gap(tmp_path):
    unknown = profile(unknown={"role": True})
    del unknown["values"]["role"]
    graph = scan(tmp_path, role(), unknown, instance())

    assert graph.edges == []
    assert gaps(graph) == [
        unavailable("aws_iam_instance_profile.host", "role"),
        (
            "aws_instance.host",
            WORKLOAD,
            "Workload IAM role is unresolved: "
            "the role of the instance profile host is unknown or sensitive",
        ),
    ]


def test_profile_whose_name_the_provider_generates_is_no_gap(tmp_path):
    generated = profile(unknown={"name": True})
    del generated["values"]["name"]
    graph = scan(tmp_path, role(), generated)

    assert ids(graph) == ["identity:iam_profile:host", "identity:iam_role:app"]
    assert gaps(graph) == []


def test_instance_whose_profile_has_no_role_has_no_relationship(tmp_path):
    graph = scan(tmp_path, profile(role_name=None), instance())

    assert graph.edges == []
    assert gaps(graph) == []


UNKNOWN_PROFILE = {"iam_instance_profile": True}


@pytest.mark.parametrize(
    "expressions, expected",
    [
        ({}, []),
        ({"ami": {"constant_value": "ami-1"}}, []),
        (
            {"iam_instance_profile": {"references": ["aws_iam_instance_profile.p"]}},
            [unavailable("aws_instance.host", "iam_instance_profile")],
        ),
        (None, [unavailable("aws_instance.host", "iam_instance_profile")]),
    ],
    ids=["not written", "other arguments", "written", "resource not in it"],
)
def test_unknown_profile_is_a_gap_only_where_it_is_written(
    tmp_path, expressions, expected
):
    graph = scan(
        tmp_path, instance(None, unknown=UNKNOWN_PROFILE, expressions=expressions)
    )

    assert ids(graph) == ["workload:ec2:host"]
    assert gaps(graph) == expected


def test_instance_without_a_profile_is_a_workload_alone(tmp_path):
    graph = scan(tmp_path, instance(None))

    assert ids(graph) == ["workload:ec2:host"]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "configuration",
    [
        [],
        {"root_module": []},
        {"root_module": {"resources": {}}},
        {"root_module": {"resources": [7, {"address": 7}]}},
        {
            "root_module": {
                "resources": [{"address": "aws_instance.host", "expressions": []}]
            }
        },
    ],
    ids=["array", "module array", "resources object", "odd records", "odd expressions"],
)
def test_configuration_of_an_unexpected_shape_is_not_trusted(tmp_path, configuration):
    data = plan_document([instance(None, unknown=UNKNOWN_PROFILE)])
    data["configuration"] = configuration
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(data), encoding="utf-8")

    assert gaps(parse_terraform_plan(path)) == [
        unavailable("aws_instance.host", "iam_instance_profile")
    ]


def test_configuration_of_another_type_with_the_label_is_not_read(tmp_path):
    graph = scan(
        tmp_path,
        planned(
            "aws_iam_instance_profile",
            "host",
            {"name": "other", "role": None},
            expressions={},
        ),
        instance(
            None,
            unknown=UNKNOWN_PROFILE,
            expressions={"iam_instance_profile": {"references": ["var.profile"]}},
        ),
    )

    assert gaps(graph) == [unavailable("aws_instance.host", "iam_instance_profile")]


def test_resource_that_the_configuration_gives_no_argument_writes_none(tmp_path):
    # Terraform leaves the expressions of such a resource out.
    data = plan_document([instance(None, unknown=UNKNOWN_PROFILE, expressions={})])
    (written,) = data["configuration"]["root_module"]["resources"]
    del written["expressions"]
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(data), encoding="utf-8")

    assert gaps(parse_terraform_plan(path)) == []


def test_module_whose_call_is_not_in_the_configuration_is_not_trusted(tmp_path):
    data = plan_document(
        [instance(None, unknown=UNKNOWN_PROFILE, expressions={}, module=("fleet",))]
    )
    data["configuration"]["root_module"]["module_calls"] = {"other": {"module": {}}}
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(data), encoding="utf-8")

    assert gaps(parse_terraform_plan(path)) == [
        unavailable("module.fleet.aws_instance.host", "iam_instance_profile")
    ]


# With the service accounts of a rendered manifest.

EKS = "eks.amazonaws.com/role-arn"


def test_annotated_service_account_meets_the_role_of_the_plan(tmp_path):
    manifest = tmp_path / "rendered.yaml"
    manifest.write_text(
        yaml.safe_dump(
            {
                "apiVersion": "v1",
                "kind": "ServiceAccount",
                "metadata": {
                    "name": "uploader",
                    "namespace": "shop",
                    "annotations": {EKS: "arn:aws:iam::111122223333:role/uploader"},
                },
            }
        ),
        encoding="utf-8",
    )
    trust = {
        "Effect": "Allow",
        "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/example"},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {
            "StringEquals": {"example:sub": "system:serviceaccount:shop:uploader"}
        },
    }
    values = {
        "name": "uploader",
        "assume_role_policy": json.dumps({"Statement": [trust]}),
    }
    path = tmp_path / "plan.json"
    path.write_text(
        json.dumps(plan_document([role("this", values), attachment("uploader")])),
        encoding="utf-8",
    )
    run(
        "scan",
        "--terraform-plan",
        path,
        "--rendered-kubernetes",
        manifest,
        "--rendered-by",
        "helm",
        "--require-complete",
        "--out",
        tmp_path / "out",
    )
    graph = read_graph(tmp_path / "out" / "boundaries.json")

    assert "identity:iam_role:uploader" not in ids(graph)
    assert [
        (edge.from_node, edge.to_node)
        for edge in graph.edges
        if edge.type.value == "assumes_identity"
    ] == [("identity:sa:shop:uploader", "identity:iam_role:this")]


# The documentation.


def test_readme_no_longer_says_that_a_plan_does_not_model_iam():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert "plan mode does not model IAM" not in readme
    assert "plan mode does not evaluate IAM" not in readme
    assert "no IAM role is read" not in readme
    assert "issues/67" not in readme
    assert "unknown until apply" in readme
