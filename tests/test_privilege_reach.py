"""Privileges that a node holds through another node.

A workload holds what the identity it assumes is granted, an IAM statement
can allow every action of one service, and a ClusterRole with an
aggregationRule holds the rules of the roles its selectors match.
"""

import json
import textwrap

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff import privilege_reach
from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import (
    BoundaryGraph,
    Edge,
    EdgeType,
    Exposure,
    ExposureState,
    Node,
    NodeType,
)
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.parsers.terraform import parse_terraform_files

EMPTY = BoundaryGraph([], [])
ASSUMED = ["edge_type=assumes_identity", "identity_assumption"]


def _findings(graph, base=EMPTY, head_graph=True):
    risk = assess_diff_risk(compute_diff(base, graph), graph if head_graph else None)
    return {item["id"]: item for item in risk["findings"]}


def _terraform(tmp_path, source, name="head"):
    directory = tmp_path / name
    directory.mkdir()
    (directory / "main.tf").write_text(textwrap.dedent(source), encoding="utf-8")
    return parse_terraform_files(str(directory))


def _k8s(tmp_path, manifest, name="head"):
    directory = tmp_path / name
    directory.mkdir()
    (directory / "manifest.yaml").write_text(manifest, encoding="utf-8")
    return parse_k8s_manifests(str(directory))


# A workload and the identity it assumes.

LAMBDA = """
resource "aws_iam_role" "app" {
  name               = "app"
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }] })
%s}

resource "aws_lambda_function" "app" {
  function_name = "app"
  role          = aws_iam_role.app.arn
}
"""
ATTACHMENT = """
resource "aws_iam_role_policy_attachment" "grant" {
  role       = aws_iam_role.app.name
  policy_arn = "%s"
}
"""
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
READ_ONLY = "arn:aws:iam::aws:policy/ReadOnlyAccess"
EVERYTHING = (
    'jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })'
)
STORAGE = 'jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:*", Resource = "*" }] })'
LAMBDA_EDGE = "workload:lambda:app->identity:iam_role:app:assumes_identity"


def test_workload_that_assumes_an_administrator_role_is_critical(tmp_path):
    findings = _findings(_terraform(tmp_path, LAMBDA % "" + ATTACHMENT % ADMIN))

    edge = findings[LAMBDA_EDGE]
    assert edge["score"] == 9
    assert edge["severity"] == "critical"
    assert edge["signals"] == [
        *ASSUMED,
        "privileged_identity",
        "identity_privilege=aws_managed_admin",
    ]


def test_workload_that_assumes_a_read_only_role_keeps_its_score(tmp_path):
    findings = _findings(_terraform(tmp_path, LAMBDA % "" + ATTACHMENT % READ_ONLY))

    edge = findings[LAMBDA_EDGE]
    assert edge["score"] == 6
    assert edge["signals"] == ASSUMED


def test_workload_that_assumes_a_role_without_policies_keeps_its_score(tmp_path):
    findings = _findings(_terraform(tmp_path, LAMBDA % ""))

    assert findings[LAMBDA_EDGE]["score"] == 6
    assert findings[LAMBDA_EDGE]["signals"] == ASSUMED


@pytest.mark.parametrize(
    "arguments,resources,flags",
    [
        (
            "",
            'resource "aws_iam_role_policy" "all" {\n  name = "all"\n'
            f"  role = aws_iam_role.app.id\n  policy = {EVERYTHING}\n}}\n",
            ["all_actions"],
        ),
        (f'  managed_policy_arns = ["{ADMIN}"]\n', "", ["aws_managed_admin"]),
        (
            f'  inline_policy {{\n    name = "all"\n    policy = {EVERYTHING}\n  }}\n',
            "",
            ["all_actions"],
        ),
        (
            "",
            f'resource "aws_iam_policy" "storage" {{\n  name = "storage"\n  policy = {STORAGE}\n}}\n'
            'resource "aws_iam_role_policy_attachment" "storage" {\n'
            "  role = aws_iam_role.app.name\n  policy_arn = aws_iam_policy.storage.arn\n}\n",
            ["service_wildcard"],
        ),
        (
            f'  managed_policy_arns = ["{ADMIN}"]\n'
            f'  inline_policy {{\n    name = "all"\n    policy = {EVERYTHING}\n  }}\n',
            "",
            ["all_actions", "aws_managed_admin"],
        ),
    ],
    ids=["inline resource", "managed argument", "inline block", "declared", "two"],
)
def test_every_way_a_role_is_granted_a_policy_reaches_its_workload(
    tmp_path, arguments, resources, flags
):
    findings = _findings(_terraform(tmp_path, LAMBDA % arguments + resources))

    assert findings[LAMBDA_EDGE]["score"] == 9
    assert findings[LAMBDA_EDGE]["signals"] == [
        *ASSUMED,
        "privileged_identity",
        *(f"identity_privilege={flag}" for flag in flags),
    ]


def test_role_that_anyone_can_assume_does_not_make_its_workload_privileged(tmp_path):
    graph = _terraform(
        tmp_path,
        """
        resource "aws_iam_role" "app" {
          name               = "app"
          assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = "*", Action = "sts:AssumeRole" }] })
        }
        resource "aws_lambda_function" "app" {
          function_name = "app"
          role          = aws_iam_role.app.arn
        }
        """,
    )
    findings = _findings(graph)

    assert (
        "privilege=wildcard_principal" in findings["identity:iam_role:app"]["signals"]
    )
    assert findings[LAMBDA_EDGE]["signals"] == ASSUMED


def test_grant_that_is_not_part_of_the_change_is_read_from_the_head_graph(tmp_path):
    base = _terraform(
        tmp_path,
        """
        resource "aws_iam_role" "app" {
          name               = "app"
          assume_role_policy = "{}"
        }
        """ + ATTACHMENT % ADMIN,
        "base",
    )
    head = _terraform(
        tmp_path,
        """
        resource "aws_iam_role" "app" {
          name               = "app"
          assume_role_policy = "{}"
        }
        resource "aws_lambda_function" "app" {
          function_name = "app"
          role          = aws_iam_role.app.arn
        }
        """ + ATTACHMENT % ADMIN,
    )

    with_graph = _findings(head, base)
    without = _findings(head, base, head_graph=False)

    assert with_graph[LAMBDA_EDGE]["score"] == 9
    assert "identity_privilege=aws_managed_admin" in with_graph[LAMBDA_EDGE]["signals"]
    # A diff file alone does not hold the unchanged attachment.
    assert without[LAMBDA_EDGE]["score"] == 6
    assert without[LAMBDA_EDGE]["signals"] == ASSUMED


WORKLOAD = """\
apiVersion: apps/v1
kind: Deployment
metadata: {{name: web, namespace: {namespace}}}
spec:
  template:
    metadata: {{labels: {{app: web}}}}
    spec: {{serviceAccountName: app, containers: [{{name: c, image: nginx}}]}}
---
"""
ROLE_AND_BINDING = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {{name: helper, namespace: prod}}
rules: {rules}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {{name: grant, namespace: prod}}
subjects: [{{kind: ServiceAccount, name: app, namespace: prod}}]
roleRef: {{kind: Role, name: helper}}
"""
GROUP_ADMIN = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {{name: grant}}
subjects: [{{kind: Group, name: "{group}"}}]
roleRef: {{kind: ClusterRole, name: cluster-admin}}
"""
WEB_EDGE = "workload:prod:web->identity:sa:prod:app:assumes_identity"


def test_workload_whose_service_account_reads_secrets_is_critical(tmp_path):
    manifest = WORKLOAD.format(namespace="prod") + ROLE_AND_BINDING.format(
        rules="[{apiGroups: [''], resources: [secrets], verbs: [get]}]"
    )
    findings = _findings(_k8s(tmp_path, manifest))

    assert findings[WEB_EDGE]["score"] == 9
    assert findings[WEB_EDGE]["signals"] == [
        *ASSUMED,
        "privileged_identity",
        "identity_privilege=rbac_secrets",
    ]


def test_workload_whose_service_account_reads_config_keeps_its_score(tmp_path):
    manifest = WORKLOAD.format(namespace="prod") + ROLE_AND_BINDING.format(
        rules="[{apiGroups: [''], resources: [configmaps], verbs: [get]}]"
    )
    findings = _findings(_k8s(tmp_path, manifest))

    assert findings[WEB_EDGE]["score"] == 6
    assert findings[WEB_EDGE]["signals"] == ASSUMED


@pytest.mark.parametrize(
    "group,privileged",
    [
        ("system:serviceaccounts", True),
        ("system:serviceaccounts:prod", True),
        ("system:authenticated", True),
        ("system:serviceaccounts:other", False),
        ("system:serviceaccounts:prod:app", False),
        ("system:unauthenticated", False),
        ("system:masters", False),
    ],
)
def test_service_account_holds_what_its_groups_are_granted(tmp_path, group, privileged):
    manifest = WORKLOAD.format(namespace="prod") + GROUP_ADMIN.format(group=group)
    findings = _findings(_k8s(tmp_path, manifest))

    expected = (
        [*ASSUMED, "privileged_identity", "identity_privilege=rbac_builtin_admin"]
        if privileged
        else ASSUMED
    )
    assert findings[WEB_EDGE]["signals"] == expected
    assert findings[WEB_EDGE]["score"] == (9 if privileged else 6)


def _chain(*extra):
    policy = Node(
        "boundary:iam_policy:all",
        NodeType.BOUNDARY,
        "all",
        {"privileges": ["all_actions"]},
    )
    nodes = [
        Node("workload:lambda:app", NodeType.WORKLOAD, "app"),
        Node("identity:iam_role:first", NodeType.IDENTITY, "first"),
        Node("identity:iam_role:second", NodeType.IDENTITY, "second"),
        Node("identity:iam_role:third", NodeType.IDENTITY, "third"),
        policy,
    ]
    edges = [
        Edge(
            "workload:lambda:app",
            "identity:iam_role:first",
            EdgeType.ASSUMES_IDENTITY,
            [],
        ),
        Edge(
            "identity:iam_role:first",
            "identity:iam_role:second",
            EdgeType.ASSUMES_IDENTITY,
            [],
        ),
        *extra,
    ]
    return BoundaryGraph(nodes, edges)


FOLLOWS = Edge(
    "identity:iam_role:second",
    "identity:iam_role:third",
    EdgeType.ASSUMES_IDENTITY,
    [],
)
GRANT = Edge(
    "identity:iam_role:third", "boundary:iam_policy:all", EdgeType.CROSSES_BOUNDARY, []
)
FIRST = "workload:lambda:app->identity:iam_role:first:assumes_identity"
SECOND = "identity:iam_role:first->identity:iam_role:second:assumes_identity"
THIRD = "identity:iam_role:second->identity:iam_role:third:assumes_identity"


def test_privilege_is_followed_through_a_chain_of_identities():
    # Listed in both orders, because the order decides what is looked at first.
    for edges in ((FOLLOWS, GRANT), (GRANT, FOLLOWS)):
        findings = _findings(_chain(*edges))

        for edge in (FIRST, SECOND, THIRD):
            assert findings[edge]["score"] == 9, edge
            assert findings[edge]["signals"] == [
                *ASSUMED,
                "privileged_identity",
                "identity_privilege=all_actions",
            ]


def test_identity_without_a_grant_at_the_end_of_its_chain_keeps_its_score():
    findings = _findings(_chain(FOLLOWS))

    for edge in (FIRST, SECOND, THIRD):
        assert findings[edge]["signals"] == ASSUMED


def test_grant_is_held_by_what_assumes_the_identity_and_not_the_reverse():
    grant = Edge(
        "identity:iam_role:first",
        "boundary:iam_policy:all",
        EdgeType.CROSSES_BOUNDARY,
        [],
    )
    findings = _findings(_chain(FOLLOWS, grant))

    assert "privileged_identity" in findings[FIRST]["signals"]
    for edge in (SECOND, THIRD):
        assert findings[edge]["signals"] == ASSUMED


def test_identities_that_assume_each_other_are_followed_once():
    back = Edge(
        "identity:iam_role:third",
        "identity:iam_role:first",
        EdgeType.ASSUMES_IDENTITY,
        [],
    )
    findings = _findings(_chain(FOLLOWS, GRANT, back))

    for edge in (
        FIRST,
        SECOND,
        THIRD,
        "identity:iam_role:third->identity:iam_role:first:assumes_identity",
    ):
        assert findings[edge]["score"] == 9, edge


def test_relationship_with_exposure_evidence_is_not_a_grant():
    exposed = Edge(
        "identity:iam_role:third",
        "boundary:iam_policy:all",
        EdgeType.CROSSES_BOUNDARY,
        [],
        exposure=Exposure(ExposureState.PRIVATE, "test"),
    )
    findings = _findings(_chain(FOLLOWS, exposed))

    assert findings[FIRST]["signals"] == ASSUMED


def test_reads_and_calls_are_not_followed_to_a_grant():
    for kind in (EdgeType.READS, EdgeType.WRITES, EdgeType.CALLS):
        other = Edge("identity:iam_role:second", "identity:iam_role:third", kind, [])
        findings = _findings(_chain(other, GRANT))

        assert findings[FIRST]["signals"] == ASSUMED, kind
        assert findings[SECOND]["signals"] == ASSUMED, kind


def test_identity_that_is_not_a_service_account_is_in_no_group(tmp_path):
    cloud = _terraform(tmp_path, LAMBDA % "")
    cluster = _k8s(
        tmp_path, GROUP_ADMIN.format(group="system:authenticated"), "cluster"
    )
    findings = _findings(
        BoundaryGraph([*cloud.nodes, *cluster.nodes], [*cloud.edges, *cluster.edges])
    )

    assert findings[LAMBDA_EDGE]["signals"] == ASSUMED


def test_policy_that_names_who_may_use_it_does_not_make_a_workload_privileged(
    tmp_path,
):
    graph = _terraform(
        tmp_path,
        LAMBDA % "" + """
        resource "aws_iam_role_policy" "open" {
          name   = "open"
          role   = aws_iam_role.app.id
          policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "arn:aws:s3:::logs/*" }] })
        }
        """,
    )
    findings = _findings(graph)

    inline = findings["boundary:iam_policy_inline:open"]
    assert "privilege=wildcard_principal" in inline["signals"]
    assert findings[LAMBDA_EDGE]["signals"] == ASSUMED


# An IAM statement that allows every action of one service.


def _policy(document):
    return (
        'resource "aws_iam_policy" "storage" {\n  name = "storage"\n'
        f"  policy = {document}\n}}\n"
    )


def _statement(action, resource='"*"', effect="Allow"):
    return (
        f'jsonencode({{ Statement = [{{ Effect = "{effect}", Action = {action}, '
        f"Resource = {resource} }}] }})"
    )


def _flags(graph):
    (node,) = [n for n in graph.nodes if n.id == "boundary:iam_policy:storage"]
    return node.metadata.get("privileges", [])


@pytest.mark.parametrize(
    "service",
    [
        "cloudformation",
        "dynamodb",
        "ec2",
        "ecs",
        "eks",
        "kms",
        "lambda",
        "organizations",
        "rds",
        "s3",
        "secretsmanager",
        "ssm",
        "sts",
    ],
)
def test_every_action_of_a_sensitive_service_is_flagged(tmp_path, service):
    graph = _terraform(tmp_path, _policy(_statement(f'"{service}:*"')))

    assert _flags(graph) == ["service_wildcard"]


@pytest.mark.parametrize(
    "document,flags",
    [
        (_statement('"S3:*"'), ["service_wildcard"]),
        (_statement('["logs:PutLogEvents", "kms:*"]'), ["service_wildcard"]),
        (_statement('"s3:*"', '["arn:aws:s3:::logs", "*"]'), ["service_wildcard"]),
        (_statement('"s3:*"', '"arn:aws:s3:::logs/*"'), []),
        (_statement('"s3:Get*"'), []),
        (_statement('"s3:*Object"'), []),
        (_statement('"logs:*"'), []),
        (_statement('"cloudwatch:*"'), []),
        (_statement('"s3:*"', effect="Deny"), []),
        (_statement('"iam:*"'), ["iam_escalation"]),
        (_statement('["*", "s3:*"]'), ["all_actions", "service_wildcard"]),
    ],
    ids=[
        "upper case",
        "one of two actions",
        "one of two resources",
        "one bucket",
        "prefix of names",
        "suffix of names",
        "logs",
        "cloudwatch",
        "deny",
        "iam",
        "with every action",
    ],
)
def test_service_wildcard_needs_a_sensitive_service_on_every_resource(
    tmp_path, document, flags
):
    assert _flags(_terraform(tmp_path, _policy(document))) == flags


def test_policy_with_a_service_wildcard_is_high(tmp_path):
    findings = _findings(_terraform(tmp_path, _policy(STORAGE)))

    policy = findings["boundary:iam_policy:storage"]
    assert policy["score"] == 6
    assert policy["signals"] == [
        "node_type=boundary",
        "new_boundary",
        "privilege=service_wildcard",
    ]


def test_policy_that_gains_a_service_wildcard_keeps_the_head_score(tmp_path):
    named = _terraform(tmp_path, _policy(_statement('"s3:GetObject"')), "named")
    every = _terraform(tmp_path, _policy(STORAGE), "every")

    gained = _findings(every, named)["boundary:iam_policy:storage"]
    lost = _findings(named, every)["boundary:iam_policy:storage"]

    assert gained["score"] == 6
    assert "privilege_added=service_wildcard" in gained["signals"]
    assert "access_not_widened" not in gained["signals"]
    assert lost["score"] == 1
    assert "access_not_widened" in lost["signals"]


def test_service_wildcard_is_read_from_an_artifact():
    node = Node(
        "boundary:iam_policy:p",
        NodeType.BOUNDARY,
        "p",
        {"privileges": ["service_wildcard"]},
    )
    findings = _findings(BoundaryGraph([node], []))

    assert "privilege=service_wildcard" in findings[node.id]["signals"]


# A ClusterRole that aggregates other ClusterRoles.

WILDCARD = "[{apiGroups: ['*'], resources: ['*'], verbs: ['*']}]"
CONFIG = "[{apiGroups: [''], resources: [configmaps], verbs: [get]}]"
WILDCARD_FLAGS = ["privilege=rbac_wildcard_resources", "privilege=rbac_wildcard_verbs"]
TOP = "boundary:rbac_cluster_role:top"


def _cluster_role(name, rules="[]", labels="{}", selectors=None):
    aggregation = (
        f"aggregationRule:\n  clusterRoleSelectors: {selectors}\n"
        if selectors is not None
        else ""
    )
    return (
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\n"
        f"metadata:\n  name: {name}\n  labels: {labels}\n{aggregation}"
        f"rules: {rules}\n---\n"
    )


def _aggregated(tmp_path, selectors, labels, rules=WILDCARD, name="head"):
    manifest = _cluster_role("top", selectors=selectors) + _cluster_role(
        "part", rules, labels
    )
    return _k8s(tmp_path, manifest, name)


def test_aggregated_cluster_role_holds_the_privileges_of_its_parts(tmp_path):
    findings = _findings(
        _aggregated(
            tmp_path,
            "[{matchLabels: {example.test/part: 'true'}}]",
            "{example.test/part: 'true'}",
        )
    )

    assert findings[TOP]["score"] == 6
    assert findings[TOP]["signals"] == [
        "node_type=boundary",
        "new_boundary",
        *WILDCARD_FLAGS,
        "aggregated_privilege",
    ]
    assert (
        "aggregated_privilege"
        not in findings["boundary:rbac_cluster_role:part"]["signals"]
    )


def test_aggregated_cluster_role_of_read_only_parts_keeps_its_score(tmp_path):
    findings = _findings(
        _aggregated(
            tmp_path,
            "[{matchLabels: {example.test/part: 'true'}}]",
            "{example.test/part: 'true'}",
            CONFIG,
        )
    )

    assert findings[TOP]["score"] == 3
    assert findings[TOP]["signals"] == ["node_type=boundary", "new_boundary"]


def test_binding_to_an_aggregated_cluster_role_is_privileged(tmp_path):
    manifest = (
        _cluster_role("top", selectors="[{matchLabels: {example.test/part: 'true'}}]")
        + _cluster_role("part", WILDCARD, "{example.test/part: 'true'}")
        + "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\n"
        "metadata: {name: grant}\n"
        "subjects: [{kind: ServiceAccount, name: app, namespace: prod}]\n"
        "roleRef: {kind: ClusterRole, name: top}\n---\n"
        + WORKLOAD.format(namespace="prod")
    )
    findings = _findings(_k8s(tmp_path, manifest))

    binding = findings[
        "identity:sa:prod:app->boundary:rbac_cluster_role:top:crosses_boundary"
    ]
    assert binding["score"] == 8
    assert binding["signals"] == [
        "edge_type=crosses_boundary",
        *WILDCARD_FLAGS,
        "aggregated_privilege",
        "cluster_scope",
    ]
    assert findings[WEB_EDGE]["signals"] == [
        *ASSUMED,
        "privileged_identity",
        "identity_privilege=rbac_wildcard_resources",
        "identity_privilege=rbac_wildcard_verbs",
    ]


IN = "{key: tier, operator: In, values: [a, b]}"
NOT_IN = "{key: tier, operator: NotIn, values: [a, b]}"


@pytest.mark.parametrize(
    "selectors,labels,selected",
    [
        ("[{matchLabels: {tier: a}}]", "{tier: a}", True),
        ("[{matchLabels: {tier: a}}]", "{tier: b}", False),
        ("[{matchLabels: {tier: a}}]", "{}", False),
        ("[{matchLabels: {tier: a, zone: x}}]", "{tier: a}", False),
        ("[{matchLabels: {tier: a, zone: x}}]", "{tier: a, zone: x}", True),
        (f"[{{matchExpressions: [{IN}]}}]", "{tier: b}", True),
        (f"[{{matchExpressions: [{IN}]}}]", "{tier: c}", False),
        (f"[{{matchExpressions: [{IN}]}}]", "{}", False),
        (f"[{{matchExpressions: [{NOT_IN}]}}]", "{tier: c}", True),
        (f"[{{matchExpressions: [{NOT_IN}]}}]", "{}", True),
        (f"[{{matchExpressions: [{NOT_IN}]}}]", "{tier: a}", False),
        ("[{matchExpressions: [{key: tier, operator: Exists}]}]", "{tier: z}", True),
        ("[{matchExpressions: [{key: tier, operator: Exists}]}]", "{}", False),
        ("[{matchExpressions: [{key: tier, operator: DoesNotExist}]}]", "{}", True),
        (
            "[{matchExpressions: [{key: tier, operator: DoesNotExist}]}]",
            "{tier: a}",
            False,
        ),
        (
            f"[{{matchLabels: {{zone: x}}, matchExpressions: [{IN}]}}]",
            "{tier: a}",
            False,
        ),
        (
            f"[{{matchLabels: {{zone: x}}, matchExpressions: [{IN}]}}]",
            "{tier: a, zone: x}",
            True,
        ),
        ("[{matchLabels: {tier: a}}, {matchLabels: {zone: x}}]", "{zone: x}", True),
        ("[{matchLabels: {tier: a}}, {matchLabels: {zone: x}}]", "{zone: y}", False),
        (
            "[{matchExpressions: [{key: tier, operator: Exists}, "
            "{key: zone, operator: In, values: [x]}]}]",
            "{tier: a}",
            False,
        ),
        (
            "[{matchExpressions: [{key: tier, operator: Exists}, "
            "{key: zone, operator: In, values: [x]}]}]",
            "{tier: a, zone: x}",
            True,
        ),
        ("[{}]", "{}", True),
        ("[{matchLabels: {}}]", "{tier: a}", True),
        ("[]", "{tier: a}", False),
        (
            "[{matchExpressions: [{key: tier, operator: Near, values: [a]}]}]",
            "{tier: a}",
            False,
        ),
    ],
)
def test_selector_of_an_aggregation_rule_decides_which_roles_are_parts(
    tmp_path, selectors, labels, selected
):
    findings = _findings(_aggregated(tmp_path, selectors, labels))

    expected = [*WILDCARD_FLAGS, "aggregated_privilege"] if selected else []
    assert findings[TOP]["signals"][2:] == expected
    assert findings[TOP]["score"] == (6 if selected else 3)


def test_aggregation_is_followed_through_an_aggregated_part(tmp_path):
    manifest = (
        _cluster_role("top", selectors="[{matchLabels: {level: middle}}]")
        + _cluster_role(
            "middle",
            labels="{level: middle}",
            selectors="[{matchLabels: {level: lower}}]",
        )
        + _cluster_role(
            "lower",
            labels="{level: lower}",
            selectors="[{matchLabels: {level: leaf}}]",
        )
        + _cluster_role("leaf", WILDCARD, "{level: leaf}")
    )
    findings = _findings(_k8s(tmp_path, manifest))

    for name in ("top", "middle", "lower"):
        assert findings[f"boundary:rbac_cluster_role:{name}"]["signals"][2:] == [
            *WILDCARD_FLAGS,
            "aggregated_privilege",
        ]


def test_cluster_roles_that_aggregate_each_other_are_followed_once(tmp_path):
    manifest = (
        _cluster_role("top", labels="{ring: a}", selectors="[{matchLabels: {ring: b}}]")
        + _cluster_role(
            "other",
            labels="{ring: b}",
            selectors="[{matchLabels: {ring: a}}, {matchLabels: {ring: c}}]",
        )
        + _cluster_role("leaf", WILDCARD, "{ring: c}")
    )
    findings = _findings(_k8s(tmp_path, manifest))

    assert findings[TOP]["signals"][2:] == [*WILDCARD_FLAGS, "aggregated_privilege"]


def test_cluster_role_that_selects_itself_holds_only_its_own_rules(tmp_path):
    manifest = _cluster_role(
        "top", WILDCARD, "{ring: a}", selectors="[{matchLabels: {ring: a}}]"
    )
    findings = _findings(_k8s(tmp_path, manifest))

    assert findings[TOP]["signals"][2:] == WILDCARD_FLAGS


def test_role_in_a_namespace_is_not_a_part(tmp_path):
    manifest = _cluster_role("top", selectors="[{}]") + (
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\n"
        "metadata: {name: part, namespace: prod, labels: {tier: a}}\n"
        f"rules: {WILDCARD}\n"
    )
    findings = _findings(_k8s(tmp_path, manifest))

    assert findings[TOP]["signals"] == ["node_type=boundary", "new_boundary"]


def test_aggregation_rule_that_gains_a_privileged_part_adds_the_privilege(tmp_path):
    parts = _cluster_role("read", CONFIG, "{tier: read}") + _cluster_role(
        "write", WILDCARD, "{tier: write}"
    )
    # Both selectors are named in each scan, so both labels are recorded.
    unused = _cluster_role(
        "unused",
        selectors="[{matchLabels: {tier: write}}, {matchLabels: {tier: read}}]",
    )
    base = _k8s(
        tmp_path,
        _cluster_role("top", selectors="[{matchLabels: {tier: read}}]")
        + parts
        + unused,
        "base",
    )
    head = _k8s(
        tmp_path,
        _cluster_role("top", selectors="[{matchLabels: {tier: write}}]")
        + parts
        + unused,
    )

    widened = _findings(head, base)[TOP]
    narrowed = _findings(base, head)[TOP]

    assert widened["change"] == "modified"
    assert widened["score"] == 6
    assert widened["signals"] == [
        "node_type=boundary",
        "modified_boundary",
        *WILDCARD_FLAGS,
        "aggregated_privilege",
        "privilege_added=rbac_wildcard_resources",
        "privilege_added=rbac_wildcard_verbs",
        "changed=aggregation_rule",
    ]
    assert narrowed["score"] == 3
    assert narrowed["signals"] == [
        "node_type=boundary",
        "modified_boundary",
        "changed=aggregation_rule",
    ]


def test_aggregation_rule_that_keeps_a_privileged_part_adds_no_privilege(tmp_path):
    parts = _cluster_role("read", CONFIG, "{tier: read}") + _cluster_role(
        "write", WILDCARD, "{tier: write}"
    )
    base = _k8s(
        tmp_path,
        _cluster_role("top", selectors="[{matchLabels: {tier: write}}]")
        + parts
        + _cluster_role("unused", selectors="[{matchLabels: {tier: read}}]"),
        "base",
    )
    head = _k8s(
        tmp_path,
        _cluster_role(
            "top",
            selectors="[{matchLabels: {tier: write}}, {matchLabels: {tier: read}}]",
        )
        + parts
        + _cluster_role("unused", selectors="[{matchLabels: {tier: read}}]"),
    )

    assert _findings(head, base)[TOP]["signals"] == [
        "node_type=boundary",
        "modified_boundary",
        *WILDCARD_FLAGS,
        "aggregated_privilege",
        "changed=aggregation_rule",
    ]


def test_privilege_of_the_base_side_comes_from_the_parts_as_they_were(tmp_path):
    base = _k8s(
        tmp_path,
        _cluster_role("top", selectors="[{matchLabels: {tier: a}}]")
        + _cluster_role("first", WILDCARD, "{tier: a}")
        + _cluster_role("second", CONFIG, "{tier: b}")
        + _cluster_role("unused", selectors="[{matchLabels: {tier: b}}]"),
        "base",
    )
    head = _k8s(
        tmp_path,
        _cluster_role("top", selectors="[{matchLabels: {tier: b}}]")
        + _cluster_role("first", CONFIG, "{tier: a}")
        + _cluster_role("second", WILDCARD, "{tier: b}")
        + _cluster_role("unused", selectors="[{matchLabels: {tier: a}}]"),
    )

    assert _findings(head, base)[TOP]["signals"] == [
        "node_type=boundary",
        "modified_boundary",
        *WILDCARD_FLAGS,
        "aggregated_privilege",
        "changed=aggregation_rule",
    ]


def test_part_that_the_change_adds_was_not_held_before(tmp_path):
    base = _k8s(
        tmp_path,
        _cluster_role("top", selectors="[{matchLabels: {tier: a}}]"),
        "base",
    )
    head = _k8s(
        tmp_path,
        _cluster_role("top", CONFIG, selectors="[{matchLabels: {tier: a}}]")
        + _cluster_role("part", WILDCARD, "{tier: a}"),
    )

    assert _findings(head, base)[TOP]["signals"] == [
        "node_type=boundary",
        "modified_boundary",
        *WILDCARD_FLAGS,
        "aggregated_privilege",
        "privilege_added=rbac_wildcard_resources",
        "privilege_added=rbac_wildcard_verbs",
        "changed=rules",
    ]


def test_part_that_is_unchanged_is_read_from_the_head_graph(tmp_path):
    # Another selector names the label in both scans, so the part is recorded
    # the same way on both sides and is not part of the change.
    unchanged = _cluster_role("part", WILDCARD, "{tier: a}") + _cluster_role(
        "other", selectors="[{matchLabels: {tier: none}}]"
    )
    base = _k8s(tmp_path, unchanged, "base")
    head = _k8s(
        tmp_path,
        unchanged + _cluster_role("top", selectors="[{matchLabels: {tier: a}}]"),
    )

    assert set(_findings(head, base)) == {TOP}
    assert _findings(head, base)[TOP]["score"] == 6
    # A diff file alone does not hold the unchanged part.
    assert _findings(head, base, head_graph=False)[TOP]["score"] == 3


def test_more_selector_checks_than_the_limit_take_every_cluster_role_as_a_part(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(privilege_reach, "MAX_SELECTOR_CHECKS", 1)
    findings = _findings(
        _aggregated(tmp_path, "[{matchLabels: {tier: a}}]", "{tier: b}")
    )

    assert findings[TOP]["signals"][2:] == [*WILDCARD_FLAGS, "aggregated_privilege"]


@pytest.mark.parametrize(
    "rule",
    [
        "everything",
        7,
        None,
        [],
        {"clusterRoleSelectors": "everything"},
        {"clusterRoleSelectors": [7, "x", ["y"]]},
        {"clusterRoleSelectors": [{"matchLabels": "all"}]},
        {"clusterRoleSelectors": [{"matchLabels": {"tier": ["a"]}}]},
        {"clusterRoleSelectors": [{"matchExpressions": "all"}]},
        {"clusterRoleSelectors": [{"matchExpressions": [7]}]},
        {
            "clusterRoleSelectors": [
                {"matchExpressions": [{"key": 7, "operator": "Exists"}]}
            ]
        },
        {
            "clusterRoleSelectors": [
                {"matchExpressions": [{"key": "tier", "operator": "In", "values": "a"}]}
            ]
        },
        {
            "clusterRoleSelectors": [
                {
                    "matchExpressions": [
                        {"key": "tier", "operator": ["In"], "values": ["a"]}
                    ]
                }
            ]
        },
    ],
)
def test_aggregation_rule_from_an_artifact_that_cannot_be_read_selects_nothing(rule):
    """Artifacts are untrusted input and must not crash or inject signals."""
    nodes = [
        Node(TOP, NodeType.BOUNDARY, "top", {"rules": [], "aggregation_rule": rule}),
        Node(
            "boundary:rbac_cluster_role:part",
            NodeType.BOUNDARY,
            "part",
            {
                "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
                "aggregation_labels": {"tier": "a"},
            },
        ),
    ]
    findings = _findings(BoundaryGraph(nodes, []))

    assert findings[TOP]["signals"] == ["node_type=boundary", "new_boundary"]


@pytest.mark.parametrize("labels", ["all", ["tier"], 7, None])
def test_labels_from_an_artifact_that_cannot_be_read_match_no_label(labels):
    part = {"rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]}
    if labels is not None:
        part["aggregation_labels"] = labels
    selectors = [{"matchLabels": {"tier": "a"}}]
    nodes = [
        Node(
            TOP,
            NodeType.BOUNDARY,
            "top",
            {"rules": [], "aggregation_rule": {"clusterRoleSelectors": selectors}},
        ),
        Node("boundary:rbac_cluster_role:part", NodeType.BOUNDARY, "part", part),
    ]
    findings = _findings(BoundaryGraph(nodes, []))

    assert findings[TOP]["signals"] == ["node_type=boundary", "new_boundary"]


# The three reproductions of the report, through the command line.

REPORTED_TERRAFORM = (
    LAMBDA % ""
    + ATTACHMENT % ADMIN
    + f'\nresource "aws_iam_policy" "storage" {{\n  name   = "storage"\n  policy = {STORAGE}\n}}\n'
)
REPORTED_MANIFEST = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: aggregate-everything}
aggregationRule:
  clusterRoleSelectors:
    - matchLabels: {rbac.example.test/aggregate: "true"}
rules: []
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: part
  labels: {rbac.example.test/aggregate: "true"}
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
"""


def test_cli_reports_each_privilege_with_a_signal(tmp_path):
    base = tmp_path / "base"
    head = tmp_path / "head"
    base.mkdir()
    head.mkdir()
    (head / "main.tf").write_text(REPORTED_TERRAFORM, encoding="utf-8")
    (head / "rbac.yaml").write_text(REPORTED_MANIFEST, encoding="utf-8")
    runner = CliRunner()
    for side in (base, head):
        scanned = runner.invoke(
            app,
            ["scan", "--path", str(side), "--out", str(tmp_path / f"{side.name}-out")],
        )
        assert scanned.exit_code == 0, scanned.output
    compared = runner.invoke(
        app,
        [
            "diff",
            "--base",
            str(tmp_path / "base-out"),
            "--head",
            str(tmp_path / "head-out"),
            "--out",
            str(tmp_path / "diff"),
        ],
    )
    assert compared.exit_code == 0, compared.output

    explained = runner.invoke(
        app, ["explain", "--diff", str(tmp_path / "diff" / "diff.json")]
    )
    report = (tmp_path / "diff" / "diff.md").read_text(encoding="utf-8")
    document = json.loads((tmp_path / "diff" / "diff.json").read_text(encoding="utf-8"))

    assert explained.exit_code == 0, explained.output
    for line in (
        "[CRITICAL score=9] workload:lambda:app -> identity:iam_role:app (assumes_identity)",
        "[HIGH score=6] boundary:iam_policy:storage (boundary)",
        "[HIGH score=6] boundary:rbac_cluster_role:aggregate-everything (boundary)",
    ):
        assert line in explained.output
    signals = {
        signal
        for finding in document["risk"]["findings"]
        for signal in finding["signals"]
    }
    assert {
        "privileged_identity",
        "identity_privilege=aws_managed_admin",
        "privilege=service_wildcard",
        "aggregated_privilege",
    } <= signals
    for signal in (
        "privileged\\_identity",
        "privilege=service\\_wildcard",
        "aggregated\\_privilege",
    ):
        assert signal in report
