"""IAM documents that allow as much as a wildcard, in every spelling.

A privilege flag that only one spelling of a grant carries can be avoided by
writing the grant in another way, and the scan then reports a narrow policy
with complete coverage.
"""

import json

import pytest

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.parsers.iam_policy import policy_privileges
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan

UNRESOLVED = "terraform.iam_policy_unresolved"
GITHUB = "token.actions.githubusercontent.com"
CLUSTER = "oidc.eks.us-east-1.amazonaws.com/id/A"
COGNITO = "cognito-identity.amazonaws.com"
ACCOUNT = "123456789012"


def flags(**statement):
    return policy_privileges({"Statement": [{"Effect": "Allow", **statement}]})


# Whom a trust policy lets in.


def trust(issuer, condition):
    provider = f"arn:aws:iam::{ACCOUNT}:oidc-provider/{issuer}"
    return flags(
        Action="sts:AssumeRoleWithWebIdentity",
        Principal={"Federated": issuer if issuer == COGNITO else provider},
        Condition=condition,
    )[0]


def subject(issuer, pattern, operator="StringLike"):
    return trust(
        issuer,
        (
            {
                "StringEquals": {f"{issuer}:aud": "sts.amazonaws.com"},
                operator: {f"{issuer}:sub": pattern},
            }
            if operator != "StringEquals"
            else {operator: {f"{issuer}:sub": pattern}}
        ),
    )


@pytest.mark.parametrize(
    ("issuer", "pattern"),
    [
        (GITHUB, "repo:*"),
        (GITHUB, "repo:*/*"),
        (GITHUB, "repo:*/*:*"),
        (GITHUB, "repo:?*/*:ref:refs/heads/main"),
        (GITHUB, "repo:*/deploy:*"),
        (GITHUB, "*:ref:refs/heads/main"),
        (GITHUB, "re*"),
        (GITHUB, ["repo:acme/app:*", "repo:*"]),
        ("gitlab.com", "project_path:*:ref_type:branch:ref:main"),
        ("app.terraform.io", "organization:*:project:*:workspace:*:run_phase:*"),
        ("github.example.com/_services/token", "repo:*/*"),
        (CLUSTER, "system:serviceaccount:*:?*"),
        (CLUSTER, "system:serviceaccount:?*:*"),
        (CLUSTER, "system:*"),
        (CLUSTER, "**"),
        (CLUSTER, "*:*"),
    ],
)
def test_pattern_that_leaves_the_tenant_open_lets_every_subject_in(issuer, pattern):
    assert subject(issuer, pattern) == ["wildcard_subject"]


@pytest.mark.parametrize(
    ("issuer", "pattern", "operator"),
    [
        (GITHUB, "repo:acme/*", "StringLike"),
        (GITHUB, "repo:acme/app:*", "StringLike"),
        (GITHUB, "repo:acme*/app:*", "StringLike"),
        (GITHUB, "repo:*/*", "StringEquals"),
        (GITHUB, "repo:acme/app:ref:refs/heads/main", "StringLike"),
        (GITHUB, "repository_owner:acme:*", "StringLike"),
        (GITHUB, "", "StringLike"),
        (GITHUB, "repo:?", "StringLike"),
        ("gitlab.com", "project_path:acme/*", "StringLike"),
        (CLUSTER, "system:serviceaccount:shop:*", "StringLike"),
        (CLUSTER, "system:serviceaccount:*:uploader", "StringLike"),
        (CLUSTER, "system:serviceaccount:*-dev:*", "StringLike"),
        (CLUSTER, "*:shop:uploader", "StringLike"),
        (CLUSTER, "?", "StringLike"),
    ],
)
def test_pattern_that_names_the_tenant_is_not_flagged(issuer, pattern, operator):
    assert subject(issuer, pattern, operator) == []


@pytest.mark.parametrize(
    ("issuer", "condition", "expected"),
    [
        (COGNITO, None, True),
        (COGNITO, {"ForAnyValue:StringLike": {f"{COGNITO}:amr": "authenticated"}}, 1),
        (COGNITO, {"StringLike": {f"{COGNITO}:aud": "*"}}, True),
        (COGNITO, {"StringEquals": {f"{COGNITO}:aud": "us-east-1:pool"}}, False),
        (COGNITO, {"StringEquals": {f"{COGNITO}:aud": "${var.pool}"}}, False),
        (COGNITO, {"StringEquals": {f"{COGNITO}:sub": "us-east-1:me"}}, False),
        (COGNITO, {"StringLike": {f"{COGNITO}:aud": "us-east-1:*"}}, False),
        (COGNITO, {"StringLike": {"aws:PrincipalOrgID": "*"}}, False),
        (COGNITO, "text", False),
        (GITHUB, {"StringEquals": {f"{GITHUB}:aud": "sts.amazonaws.com"}}, True),
    ],
)
def test_shared_identity_provider_is_told_apart_by_its_audience(
    issuer, condition, expected
):
    # The tokens of every identity pool in AWS name this one provider.
    assert trust(issuer, condition) == ["wildcard_subject"] * expected


# The actions and the resources that a flag is about.


@pytest.mark.parametrize(
    "action",
    ["iam:Pass*", "iam:P*", "iam:?assRole", "IAM:passrole", "iam:**", "iam:?*"],
)
def test_pattern_that_covers_passing_a_role_is_an_escalation(action):
    assert flags(Action=[action], Resource="*") == (["iam_escalation"], True)


@pytest.mark.parametrize("action", ["iam:Get*", "iam:PassRoles", "iam:List?", "sts:P*"])
def test_pattern_that_does_not_cover_it_is_none(action):
    assert flags(Action=action, Resource="*") == ([], True)


def test_every_action_has_one_flag():
    assert flags(Action="**", Resource="*") == (["all_actions"], True)
    assert flags(Action="s3:**", Resource="**") == (["service_wildcard"], True)


@pytest.mark.parametrize(
    "resource",
    [
        "arn:aws:iam::*:*",
        "arn:*:iam::*:*",
        "arn:aws*:iam::*:*",
        "arn:aws:iam::*",
        f"arn:aws:iam::{ACCOUNT}:*",
        f"arn:aws-us-gov:iam::{ACCOUNT}:role/*",
        "arn:${data.aws_partition.p.partition}:iam::${var.account}:role/*",
        ["arn:aws:iam::123456789012:role/app", "arn:aws:iam::*:role/*"],
        "arn:aws:iam::*:user/*",
        f"arn:aws:iam::{ACCOUNT}:policy/*",
    ],
)
def test_resource_that_covers_every_one_of_a_kind_counts_as_every_resource(resource):
    assert flags(Action="iam:*", Resource=resource) == (["iam_escalation"], True)


@pytest.mark.parametrize(
    "resource",
    [
        f"arn:aws:iam::{ACCOUNT}:role/app",
        f"arn:aws:iam::{ACCOUNT}:role/app-*",
        f"arn:aws:iam::{ACCOUNT}:user/${{aws:username}}",
        "arn:aws:iam::*:server-certificate/*",
        "arn:aws:iam::${var.account}:role/${var.name}",
        "${aws_iam_role.app.arn}",
        "${data.aws_iam_role.app.arn}",
        "${aws_iam_role.app[0].arn}/*",
        "${aws_iam_role.app[each.key].arn}",
        "${aws_iam_role.app[*].arn}",
        "",
        "?",
        [],
        None,
    ],
)
def test_named_resource_is_neither_flagged_nor_unresolved(resource):
    assert flags(Action="iam:*", Resource=resource) == ([], True)


def test_everything_but_the_listed_resources_is_nearly_everything():
    excluded = f"arn:aws:iam::{ACCOUNT}:role/break-glass"
    assert flags(Action="iam:*", NotResource=excluded)[0] == ["iam_escalation"]
    excluded = ["arn:aws:s3:::audit/*"]
    assert flags(Action="s3:*", NotResource=excluded)[0] == ["service_wildcard"]
    excluded = f"arn:aws:sqs:us-east-1:{ACCOUNT}:*"
    assert flags(Action="s3:*", NotResource=excluded)[0] == ["service_wildcard"]


@pytest.mark.parametrize(
    ("action", "excluded"),
    [
        ("iam:*", "*"),
        ("iam:*", "arn:aws:iam::*:*"),
        ("iam:PassRole", ["arn:aws:iam::*:role/*"]),
        ("s3:*", "arn:aws:s3:::*"),
        ("s3:*", ["arn:aws:sqs:*:*:q", "*"]),
    ],
)
def test_statement_that_leaves_every_resource_out_grants_nothing(action, excluded):
    assert flags(Action=action, NotResource=excluded) == ([], True)


@pytest.mark.parametrize(
    "resource",
    [
        "${var.scope}",
        "${local.scope}",
        "${module.roles.arn}",
        "${each.value}",
        '${terraform.workspace == "dev" ? "*" : aws_iam_role.app.arn}',
        "${concat(var.scopes, [])}",
        "${var.prefix}*",
        '${upper("${var.prefix}")}',
        "${" * 60 + "local.a" + "}" * 60,
        '${join("", [for k, v in { a = var.b } : v])}',
        ["${aws_iam_role.app.arn}", "${var.scope}"],
    ],
)
@pytest.mark.parametrize("action", ["iam:PassRole", "s3:*"])
def test_flag_that_hangs_on_an_unknown_resource_is_unresolved(action, resource):
    assert flags(Action=action, Resource=resource) == ([], False)


def test_unknown_resource_without_a_flag_at_stake_is_resolved():
    assert flags(Action=["s3:GetObject", "logs:*"], Resource="${var.x}") == ([], True)
    both = [
        {"Effect": "Allow", "Action": "iam:*", "Resource": "${var.x}"},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
    ]
    assert policy_privileges({"Statement": both}) == (["iam_escalation"], True)


# In Terraform source.


ROLE = """
resource "aws_iam_role" "%s" {
  name               = "%s"
  assume_role_policy = "{}"
}
"""


def scan(tmp_path, text, name="main.tf"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text(text, encoding="utf-8")
    return parse_terraform_files(str(tmp_path))


def inline(resource, action="iam:*"):
    return (
        ROLE % ("app", "app") + 'resource "aws_iam_role_policy" "p" {\n  name = "p"\n'
        "  role = aws_iam_role.app.id\n  policy = jsonencode({ Statement = [{\n"
        f'    Effect = "Allow", Action = "{action}", Resource = {resource}\n  }}] }})\n}}\n'
    )


def privileges(graph, node_id="boundary:iam_policy_inline:p"):
    (node,) = [node for node in graph.nodes if node.id == node_id]
    return node.metadata.get("privileges", [])


def codes(graph):
    return [gap.code for gap in graph.coverage.gaps]


@pytest.mark.parametrize(
    ("declared", "resource"),
    [
        ('variable "scope" {\n  default = "*"\n}\n', "var.scope"),
        ('variable "scope" {\n  default = ["*"]\n}\n', "var.scope"),
        ('locals {\n  scope = "*"\n}\n', "local.scope"),
        ('locals {\n  scope = ["arn:aws:iam::1:role/a", "*"]\n}\n', "local.scope"),
        (
            'locals {\n  scope = var.scope\n}\nvariable "scope" {\n  default = "*"\n}\n',
            "[local.scope]",
        ),
        ('locals {\n  scope = [local.all]\n  all = "*"\n}\n', "local.scope"),
    ],
)
def test_wildcard_behind_a_local_or_a_default_is_followed(tmp_path, declared, resource):
    graph = scan(tmp_path, declared + inline(resource))

    assert privileges(graph) == ["iam_escalation"]
    assert codes(graph) == []


@pytest.mark.parametrize(
    ("declared", "expected"),
    [
        # Another value can be given for a variable, whatever its default is.
        ('variable "scope" {\n  default = "arn:aws:iam::1:role/a"\n}\n', [UNRESOLVED]),
        ('variable "scope" {\n  type = string\n}\n', [UNRESOLVED]),
        ("", [UNRESOLVED]),
        ("locals {\n  s = 1\n}\n", [UNRESOLVED]),
    ],
)
def test_variable_that_can_be_a_wildcard_is_a_gap(tmp_path, declared, expected):
    graph = scan(tmp_path, declared + inline("var.scope"))

    assert privileges(graph) == []
    assert codes(graph) == expected


@pytest.mark.parametrize(
    "stated",
    ["aws_iam_role.app.arn", '"arn:aws:iam::1:role/a"', "[aws_iam_role.app.arn]"],
)
def test_local_that_names_a_role_is_no_gap(tmp_path, stated):
    graph = scan(
        tmp_path, f"locals {{\n  scope = {stated}\n}}\n" + inline("local.scope")
    )

    assert (privileges(graph), codes(graph)) == ([], [])


def test_locals_that_name_each_other_are_a_gap(tmp_path):
    loop = "locals {\n  a = local.b\n  b = [local.a]\n}\n"
    graph = scan(tmp_path, loop + inline("local.a"))

    assert (privileges(graph), codes(graph)) == ([], [UNRESOLVED])


def test_unknown_part_of_a_local_list_is_a_gap(tmp_path):
    parts = 'locals {\n  scope = [local.missing, "arn:aws:iam::1:role/a"]\n}\n'

    assert codes(scan(tmp_path, parts + inline("local.scope"))) == [UNRESOLVED]


def test_default_in_the_json_syntax_is_followed(tmp_path):
    (tmp_path / "vars.tf.json").write_text(
        json.dumps({"variable": {"scope": {"default": "*"}}}), encoding="utf-8"
    )

    assert privileges(scan(tmp_path, inline("var.scope"))) == ["iam_escalation"]


# A policy of the account that has the name of one that AWS manages.


ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
OWN = f"arn:aws:iam::{ACCOUNT}:policy/AdministratorAccess"
MANAGED_ID = "boundary:iam_policy:AdministratorAccess"
OWN_ID = "boundary:iam_policy:customer:AdministratorAccess"


def attach(role, arn, label=None):
    return (
        f'resource "aws_iam_role_policy_attachment" "{label or role}" {{\n'
        f"  role = aws_iam_role.{role}.name\n  policy_arn = {arn}\n}}\n"
    )


def declared(label="AdministratorAccess", name="AdministratorAccess"):
    return (
        f'resource "aws_iam_policy" "{label}" {{\n  name = "{name}"\n'
        '  policy = jsonencode({ Statement = [{ Effect = "Allow",'
        ' Action = "logs:PutLogEvents", Resource = "*" }] })\n}\n'
    )


ROLES = ROLE % ("app", "app") + ROLE % ("ci", "ci")


def holders(graph):
    return {
        (edge.from_node.rpartition(":")[2], edge.to_node)
        for edge in graph.edges
        if edge.reason == "IAM role policy attachment"
    }


@pytest.mark.parametrize(
    "own",
    [
        attach("app", f'"{OWN}"'),
        declared() + attach("app", "aws_iam_policy.AdministratorAccess.arn"),
        declared(name="team") + attach("app", "aws_iam_policy.AdministratorAccess.arn"),
    ],
)
@pytest.mark.parametrize("first", [True, False])
def test_managed_policy_is_told_apart_from_one_of_its_name(tmp_path, own, first):
    managed = attach("ci", f'"{ADMIN}"')
    text = managed + own if first else own + managed
    graph = scan(tmp_path, ROLES + text)

    assert holders(graph) == {("app", OWN_ID), ("ci", MANAGED_ID)}
    assert privileges(graph, MANAGED_ID) == ["aws_managed_admin"]
    assert privileges(graph, OWN_ID) == []
    names = {node.name for node in graph.nodes if node.id in (OWN_ID, MANAGED_ID)}
    assert names == {"AdministratorAccess"}


def test_switch_to_the_managed_policy_is_a_new_grant(tmp_path):
    held = attach("ci", f'"{ADMIN}"')
    base = scan(tmp_path / "a", ROLES + held + attach("app", f'"{OWN}"'))
    head = scan(tmp_path / "b", ROLES + held + attach("app", f'"{ADMIN}"'))
    risk = assess_diff_risk(compute_diff(base, head), head)
    found = {item["id"]: item for item in risk["findings"]}

    edge = found[f"identity:iam_role:app->{MANAGED_ID}:crosses_boundary"]
    assert "privilege=aws_managed_admin" in edge["signals"]


def test_policy_that_is_looked_up_by_its_name_keeps_its_node(tmp_path):
    # Whose policy a bare name finds is not known.
    data = 'data "aws_iam_policy" "it" {\n  name = "ReadOnlyAccess"\n}\n'
    graph = scan(tmp_path, ROLES + data + attach("ci", "data.aws_iam_policy.it.arn"))

    assert holders(graph) == {("ci", "boundary:iam_policy:ReadOnlyAccess")}


def test_policy_that_only_reads_is_told_apart_as_well(tmp_path):
    graph = scan(tmp_path, ROLES + declared("AmazonS3ReadOnlyAccess", "team"))

    assert "boundary:iam_policy:customer:AmazonS3ReadOnlyAccess" in {
        node.id for node in graph.nodes
    }


def test_other_policies_keep_their_nodes(tmp_path):
    graph = scan(
        tmp_path / "x",
        ROLES
        + declared("team", "AdministratorAccess")
        + attach("app", f'"arn:aws:iam::{ACCOUNT}:policy/data"')
        + attach("ci", "aws_iam_policy.team.arn"),
    )

    assert holders(graph) == {
        ("app", "boundary:iam_policy:data"),
        ("ci", "boundary:iam_policy:team"),
    }


def plan_of(tmp_path, *resources):
    def change(kind, name, after):
        return {
            "address": f"{kind}.{name}",
            "mode": "managed",
            "type": kind,
            "name": name,
            "provider_name": "registry.terraform.io/hashicorp/aws",
            "change": {"actions": ["create"], "after": after, "after_unknown": {}},
        }

    changes = [change(*item) for item in resources]
    planned = [
        {
            "address": item["address"],
            "mode": "managed",
            "type": item["type"],
            "name": item["name"],
            "provider_name": item["provider_name"],
            "values": item["change"]["after"],
            "sensitive_values": {},
        }
        for item in changes
    ]
    path = tmp_path / "plan.json"
    path.write_text(
        json.dumps(
            {
                "format_version": "1.2",
                "terraform_version": "1.9.0",
                "planned_values": {"root_module": {"resources": planned}},
                "resource_changes": changes,
                "configuration": {"root_module": {}},
            }
        ),
        encoding="utf-8",
    )
    return parse_terraform_plan(path)


@pytest.mark.parametrize("in_the_plan", [True, False])
def test_managed_policy_is_told_apart_in_a_plan(tmp_path, in_the_plan):
    policy = {"name": "AdministratorAccess", "arn": OWN, "policy": '{"Statement": []}'}
    graph = plan_of(
        tmp_path,
        *(
            ("aws_iam_role", n, {"name": n, "assume_role_policy": "{}"})
            for n in ("app", "ci")
        ),
        *([("aws_iam_policy", "AdministratorAccess", policy)] if in_the_plan else []),
        ("aws_iam_role_policy_attachment", "a", {"role": "app", "policy_arn": OWN}),
        ("aws_iam_role_policy_attachment", "b", {"role": "ci", "policy_arn": ADMIN}),
    )

    assert holders(graph) == {("app", OWN_ID), ("ci", MANAGED_ID)}
    assert privileges(graph, MANAGED_ID) == ["aws_managed_admin"]
    assert privileges(graph, OWN_ID) == []
