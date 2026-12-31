"""Risk scores reflect what a role or policy grants and who receives it."""

import textwrap
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import BoundaryGraph, Edge, EdgeType, Node, NodeType
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.parsers.terraform import parse_terraform_files

EXAMPLE_POLICY = Path(__file__).resolve().parents[1] / "examples" / "policy.yaml"

EVERYONE_ADMIN = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: everyone-admin}
subjects:
  - kind: Group
    name: system:unauthenticated
roleRef: {kind: ClusterRole, name: cluster-admin, apiGroup: rbac.authorization.k8s.io}
"""


def _findings(graph):
    risk = assess_diff_risk(compute_diff(BoundaryGraph([], []), graph), graph)
    return {item["id"]: item for item in risk["findings"]}


def _k8s(tmp_path, manifest):
    (tmp_path / "rbac.yaml").write_text(manifest, encoding="utf-8")
    return parse_k8s_manifests(str(tmp_path))


def _role(rules, kind="Role"):
    return (
        f"apiVersion: rbac.authorization.k8s.io/v1\nkind: {kind}\n"
        f"metadata: {{name: helper, namespace: prod}}\nrules: {rules}\n"
    )


def _binding(role_kind="Role", kind="RoleBinding", subject=None):
    subject = subject or "{kind: ServiceAccount, name: app, namespace: prod}"
    return (
        f"---\napiVersion: rbac.authorization.k8s.io/v1\nkind: {kind}\n"
        "metadata: {name: grant, namespace: prod}\n"
        f"subjects: [{subject}]\n"
        f"roleRef: {{kind: {role_kind}, name: helper}}\n"
    )


READ_ONLY = "[{apiGroups: [''], resources: [configmaps], verbs: [get, list]}]"


def test_anonymous_cluster_admin_binding_is_critical(tmp_path):
    findings = _findings(_k8s(tmp_path, EVERYONE_ADMIN))
    edge = findings[
        "identity:group:system:unauthenticated->"
        "boundary:rbac_cluster_role:cluster-admin:crosses_boundary"
    ]
    assert edge["score"] == 10
    assert edge["severity"] == "critical"
    assert edge["signals"] == [
        "edge_type=crosses_boundary",
        "privilege=rbac_builtin_admin",
        "broad_subject",
        "cluster_scope",
    ]
    role = findings["boundary:rbac_cluster_role:cluster-admin"]
    assert role["score"] == 6
    assert "privilege=rbac_builtin_admin" in role["signals"]


def test_example_policy_blocks_anonymous_cluster_admin(tmp_path):
    runner = CliRunner()
    for side, manifest in (("base", "# empty\n"), ("head", EVERYONE_ADMIN)):
        source = tmp_path / f"{side}-src"
        source.mkdir()
        (source / "rbac.yaml").write_text(manifest, encoding="utf-8")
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
    assert "max severity=critical" in diff.output
    review = (out / "diff.md").read_text(encoding="utf-8")
    assert (
        "privilege=rbac\\_builtin\\_admin, broad\\_subject, cluster\\_scope" in review
    )
    result = runner.invoke(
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
    assert result.exit_code == 1, result.output
    assert "rule block_severity_at_or_above" in result.output


def test_read_only_role_bound_to_one_service_account_keeps_its_score(tmp_path):
    findings = _findings(_k8s(tmp_path, _role(READ_ONLY) + _binding()))
    edge = findings[
        "identity:sa:prod:app->boundary:rbac_role:prod:helper:crosses_boundary"
    ]
    assert (edge["score"], edge["signals"]) == (4, ["edge_type=crosses_boundary"])
    role = findings["boundary:rbac_role:prod:helper"]
    assert (role["score"], role["signals"]) == (
        3,
        ["node_type=boundary", "new_boundary"],
    )


@pytest.mark.parametrize(
    ("rules", "flags"),
    [
        ("[{resources: [configmaps], verbs: ['*']}]", ["rbac_wildcard_verbs"]),
        ("[{resources: ['*'], verbs: [get]}]", ["rbac_wildcard_resources"]),
        ("[{resources: [secrets], verbs: [get]}]", ["rbac_secrets"]),
        ("[{resources: [secrets], verbs: [create]}]", []),
        ("[{resources: [serviceaccounts/token], verbs: [create]}]", ["rbac_token"]),
        ("[{resources: ['*/token'], verbs: [create]}]", ["rbac_token"]),
        ("[{resources: [serviceaccounts/token], verbs: [get]}]", []),
        ("[{resources: [serviceaccounts], verbs: [create]}]", []),
        ("[{resources: [nodes/proxy], verbs: [get]}]", ["rbac_nodes"]),
        ("[{resources: ['*/proxy'], verbs: [create]}]", ["rbac_nodes"]),
        ("[{resources: [nodes, services/proxy], verbs: [get]}]", []),
        (
            "[{resources: [mutatingwebhookconfigurations], verbs: [patch]}]",
            ["rbac_webhooks"],
        ),
        (
            "[{resources: [ValidatingWebhookConfigurations], verbs: [update]}]",
            ["rbac_webhooks"],
        ),
        (
            "[{resources: [mutatingadmissionpolicies], verbs: [create]}]",
            ["rbac_webhooks"],
        ),
        ("[{resources: [mutatingwebhookconfigurations], verbs: [get, list]}]", []),
        ("[{resources: [pods/exec], verbs: [create]}]", ["rbac_exec"]),
        ("[{resources: [roles], verbs: [bind]}]", ["rbac_escalation"]),
        ("[{resources: [users], verbs: [impersonate]}]", ["rbac_escalation"]),
        ("[{resources: [clusterroles], verbs: [escalate]}]", ["rbac_escalation"]),
        (
            "[{resources: ['*'], verbs: ['*']}]",
            ["rbac_wildcard_resources", "rbac_wildcard_verbs"],
        ),
        ("[{nonResourceURLs: [/healthz], verbs: [get]}]", []),
        ("[text, {resources: 7, verbs: null}]", []),
    ],
)
def test_role_rules_determine_privilege_signals(tmp_path, rules, flags):
    findings = _findings(_k8s(tmp_path, _role(rules) + _binding()))
    role = findings["boundary:rbac_role:prod:helper"]
    assert [s for s in role["signals"] if s.startswith("privilege=")] == [
        f"privilege={flag}" for flag in flags
    ]
    assert role["score"] == (6 if flags else 3)
    edge = findings[
        "identity:sa:prod:app->boundary:rbac_role:prod:helper:crosses_boundary"
    ]
    assert edge["score"] == (7 if flags else 4)


@pytest.mark.parametrize(
    ("rules", "created"),
    [
        ("[{resources: [pods], verbs: [create]}]", True),
        ("[{resources: [deployments, jobs], verbs: [get, patch]}]", True),
        ("[{resources: [cronjobs], verbs: [update]}]", True),
        ("[{resources: [daemonsets], verbs: ['*']}]", True),
        ("[{resources: [pods, deployments], verbs: [get, delete]}]", False),
        ("[{resources: [deployments/scale], verbs: [update]}]", False),
        ("[{resources: [configmaps], verbs: [create]}]", False),
    ],
)
def test_role_that_starts_workloads_says_so_without_a_flag(tmp_path, rules, created):
    """A pod runs as any service account of its namespace, and most roles for
    a deployment need this."""
    findings = _findings(_k8s(tmp_path, _role(rules) + _binding()))
    role = findings["boundary:rbac_role:prod:helper"]

    assert ("starts_workloads" in role["signals"]) is created
    assert "privilege=" not in " ".join(role["signals"]).replace(
        "privilege=rbac_wildcard_verbs", ""
    )
    if "'*'" not in rules:
        assert role["score"] == 3


@pytest.mark.parametrize(
    "subject",
    [
        "{kind: Group, name: 'system:unauthenticated'}",
        "{kind: Group, name: 'system:authenticated'}",
        "{kind: Group, name: 'system:serviceaccounts'}",
        "{kind: User, name: 'system:anonymous'}",
    ],
)
def test_binding_to_everyone_is_a_broad_subject(tmp_path, subject):
    findings = _findings(_k8s(tmp_path, _role(READ_ONLY) + _binding(subject=subject)))
    (edge,) = [item for item in findings.values() if item["kind"] == "edge"]
    assert edge["score"] == 7
    assert edge["signals"] == ["edge_type=crosses_boundary", "broad_subject"]


def test_named_group_is_not_a_broad_subject(tmp_path):
    subject = "{kind: Group, name: 'system:authenticated-reviewers'}"
    findings = _findings(_k8s(tmp_path, _role(READ_ONLY) + _binding(subject=subject)))
    (edge,) = [item for item in findings.values() if item["kind"] == "edge"]
    assert edge["score"] == 4


def test_cluster_role_binding_scores_above_a_namespaced_binding(tmp_path):
    manifest = _role(READ_ONLY, "ClusterRole") + _binding(
        "ClusterRole", "ClusterRoleBinding"
    )
    findings = _findings(_k8s(tmp_path, manifest))
    (edge,) = [item for item in findings.values() if item["kind"] == "edge"]
    assert edge["score"] == 5
    assert edge["signals"] == ["edge_type=crosses_boundary", "cluster_scope"]


def _terraform(tmp_path, source):
    # Written as bytes so each case controls its own line endings.
    (tmp_path / "main.tf").write_bytes(textwrap.dedent(source).encode("utf-8"))
    return parse_terraform_files(str(tmp_path))


def _privileges(graph, node_id):
    (node,) = [node for node in graph.nodes if node.id == node_id]
    return node.metadata.get("privileges", [])


def _policy(document):
    return (
        f'resource "aws_iam_policy" "p" {{\n  name   = "p"\n  policy = {document}\n}}\n'
    )


ADMIN_JSON = '{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}'


@pytest.mark.parametrize(
    ("document", "flags"),
    [
        (
            'jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })',
            ["all_actions"],
        ),
        (f"<<EOT\n{ADMIN_JSON}\nEOT", ["all_actions"]),
        (f"<<-EOT\n    {ADMIN_JSON}\n  EOT", ["all_actions"]),
        (f"<<EOT\r\n{ADMIN_JSON}\r\nEOT", ["all_actions"]),
        (
            'jsonencode({ Statement = { Effect = "Allow", NotAction = "iam:*", Resource = "*" } })',
            ["all_actions"],
        ),
        (
            'jsonencode({ Statement = [{ Effect = "Deny", Action = "*", Resource = "*" }] })',
            [],
        ),
        (
            'jsonencode({ Statement = [{ Effect = "Allow", Action = ["s3:GetObject"], Resource = "*" }] })',
            [],
        ),
        (
            'jsonencode({ Statement = [{ Effect = "Allow", Action = ["iam:PassRole"], Resource = "*" }] })',
            ["iam_escalation"],
        ),
        (
            'jsonencode({ Statement = [{ Effect = "Allow", Action = "iam:PassRole", '
            'Resource = "arn:aws:iam::111122223333:role/app" }] })',
            [],
        ),
        (
            # A referenced resource is a specific resource, not a wildcard.
            'jsonencode({ Statement = [{ Effect = "Allow", Action = "iam:*", '
            "Resource = aws_iam_role.app.arn }] })",
            [],
        ),
    ],
)
def test_iam_policy_document_privileges(tmp_path, document, flags):
    graph = _terraform(tmp_path, _policy(document))
    assert _privileges(graph, "boundary:iam_policy:p") == flags
    assert graph.coverage.gaps == ()
    node = _findings(graph)["boundary:iam_policy:p"]
    assert node["score"] == (6 if flags else 3)


def _allows(actions, resources='"*"', key="Resource"):
    listed = ", ".join(f'"{action}"' for action in actions.split())
    return (
        'jsonencode({ Statement = [{ Effect = "Allow", '
        f"Action = [{listed}], {key} = {resources} }}] }})"
    )


ESCALATES = {
    "role": [
        "iam:AttachRolePolicy",
        "iam:DeleteRolePermissionsBoundary",
        "iam:DeleteRolePolicy",
        "iam:DetachRolePolicy",
        "iam:PassRole",
        "iam:PutRolePermissionsBoundary",
        "iam:PutRolePolicy",
        "iam:UpdateAssumeRolePolicy",
    ],
    "policy": ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"],
    "group": ["iam:AddUserToGroup", "iam:AttachGroupPolicy", "iam:PutGroupPolicy"],
    "user": [
        "iam:AttachUserPolicy",
        "iam:CreateAccessKey",
        "iam:CreateLoginProfile",
        "iam:DeleteUserPermissionsBoundary",
        "iam:DeleteUserPolicy",
        "iam:DetachUserPolicy",
        "iam:PutUserPermissionsBoundary",
        "iam:PutUserPolicy",
        "iam:UpdateLoginProfile",
    ],
}
READS_SECRETS = [
    "secretsmanager:BatchGetSecretValue",
    "secretsmanager:GetSecretValue",
]
RUNS_CODE = {
    "arn:aws:ec2:*:*:instance/": ["ssm:SendCommand", "ssm:StartSession"],
    "arn:aws:ecs:*:*:task/": ["ecs:ExecuteCommand"],
    "arn:aws:lambda:*:*:function:": [
        "lambda:UpdateFunctionCode",
        "lambda:UpdateFunctionConfiguration",
    ],
}
FLAGGED = [
    *(
        (action, f"arn:aws:iam::*:{kind}/", "iam_escalation")
        for kind, actions in ESCALATES.items()
        for action in actions
    ),
    *(
        (action, "arn:aws:secretsmanager:*:*:secret:", "iam_secrets")
        for action in READS_SECRETS
    ),
    *(
        (action, prefix, "iam_exec")
        for prefix, actions in RUNS_CODE.items()
        for action in actions
    ),
]


@pytest.mark.parametrize("action,prefix,flag", FLAGGED)
def test_action_that_leads_to_more_is_flagged_on_every_resource(
    tmp_path, action, prefix, flag
):
    account = prefix.replace(":*:*:", ":eu-west-1:111122223333:").replace(
        "::*:", "::111122223333:"
    )
    cases = {
        "all": (_allows(action), [flag]),
        "kind": (_allows(action, f'"{prefix}*"'), [flag]),
        "account": (_allows(action, f'"{account}*"'), [flag]),
        "pattern": (_allows(f"{action[:-1]}*"), [flag]),
        "case": (_allows(action.upper()), [flag]),
        "one": (_allows(action, f'"{account}app"'), []),
        "some": (_allows(action, f'"{account}app-*"'), []),
        "reference": (_allows(action, "aws_iam_role.app.arn"), []),
        "elsewhere": (_allows(action, '"arn:aws:s3:::*"'), []),
        "but one": (_allows(action, f'"{account}app"', "NotResource"), [flag]),
        "but all": (_allows(action, f'"{prefix}*"', "NotResource"), []),
    }
    for name, (document, flags) in cases.items():
        (tmp_path / name).mkdir()
        graph = _terraform(tmp_path / name, _policy(document))
        assert (name, _privileges(graph, "boundary:iam_policy:p")) == (name, flags)
        assert graph.coverage.gaps == ()


@pytest.mark.parametrize("action,prefix,flag", FLAGGED[::4])
def test_flagged_action_on_a_resource_that_is_not_known_is_a_gap(
    tmp_path, action, prefix, flag
):
    graph = _terraform(tmp_path, _policy(_allows(action, "var.resource")))

    assert _privileges(graph, "boundary:iam_policy:p") == []
    assert [gap.code for gap in graph.coverage.gaps] == [
        "terraform.iam_policy_unresolved"
    ]


@pytest.mark.parametrize(
    "actions,flags",
    [
        ("iam:*", ["iam_escalation"]),
        ("iam:Put*", ["iam_escalation"]),
        ("iam:Get* iam:List*", []),
        ("iam:CreateRole iam:TagRole iam:CreatePolicy", []),
        # Every action of such a service has a flag that says so.
        ("lambda:*", ["service_wildcard"]),
        ("secretsmanager:* ssm:StartSession", ["iam_exec", "service_wildcard"]),
        ("ecs:*", ["service_wildcard"]),
        ("*", ["all_actions"]),
        ("ssm:GetParameter lambda:InvokeFunction secretsmanager:ListSecrets", []),
        (
            "iam:PutRolePolicy secretsmanager:GetSecretValue ssm:SendCommand",
            ["iam_escalation", "iam_exec", "iam_secrets"],
        ),
    ],
)
def test_flags_of_several_actions(tmp_path, actions, flags):
    graph = _terraform(tmp_path, _policy(_allows(actions)))

    assert _privileges(graph, "boundary:iam_policy:p") == flags


def test_new_flag_is_scored_like_any_other(tmp_path):
    for action, _, flag in FLAGGED:
        directory = tmp_path / action.replace(":", "-")
        directory.mkdir()
        graph = _terraform(directory, _policy(_allows(action)))
        node = _findings(graph)["boundary:iam_policy:p"]
        assert node["score"] == 6
        assert f"privilege={flag}" in node["signals"]


def test_readme_lists_the_flagged_actions():
    readme = (Path(__file__).parents[1] / "README.md").read_text(encoding="utf-8")
    for action, _, flag in FLAGGED:
        assert f"`{action}`" in readme, action
        assert f"| `{flag}` |" in readme


def test_iam_policy_document_data_source_is_resolved(tmp_path):
    graph = _terraform(
        tmp_path,
        """
        data "aws_iam_policy_document" "admin" {
          statement {
            actions   = ["*"]
            resources = ["*"]
          }
        }
        """ + _policy("data.aws_iam_policy_document.admin.json"),
    )
    assert _privileges(graph, "boundary:iam_policy:p") == ["all_actions"]
    assert graph.coverage.gaps == ()


def test_editing_a_policy_document_data_source_changes_the_policy_node(tmp_path):
    template = """
        data "aws_iam_policy_document" "doc" {{
          statement {{
            actions   = ["{action}"]
            resources = ["*"]
          }}
        }}
        """
    graphs = []
    for index, action in enumerate(("s3:GetObject", "s3:PutObject")):
        directory = tmp_path / str(index)
        directory.mkdir()
        graphs.append(
            _terraform(
                directory,
                template.format(action=action)
                + _policy("data.aws_iam_policy_document.doc.json"),
            )
        )
    delta = compute_diff(*graphs)
    assert [node.id for node in delta.added_nodes] == ["boundary:iam_policy:p"]


@pytest.mark.parametrize(
    "document",
    [
        "var.policy_json",
        "data.aws_iam_policy_document.missing.json",
        'jsonencode({ Statement = [{ Effect = "Allow", Action = var.actions, Resource = "*" }] })',
        "jsonencode(local.document)",
        '"not json"',
    ],
)
def test_unreadable_policy_document_is_a_coverage_gap(tmp_path, document):
    graph = _terraform(tmp_path, _policy(document))
    assert _privileges(graph, "boundary:iam_policy:p") == []
    assert [(gap.code, gap.resource) for gap in graph.coverage.gaps] == [
        ("terraform.iam_policy_unresolved", "p")
    ]


@pytest.mark.parametrize(
    ("statement", "flags"),
    [
        ('{ Effect = "Allow", Principal = "*", Action = "sts:AssumeRole" }', True),
        (
            '{ Effect = "Allow", Principal = { AWS = "*" }, Action = "sts:AssumeRole" }',
            True,
        ),
        (
            '{ Effect = "Allow", Principal = { AWS = ["arn:aws:iam::111122223333:root", "*"] }, '
            'Action = "sts:AssumeRole" }',
            True,
        ),
        (
            '{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, '
            'Action = "sts:AssumeRole" }',
            False,
        ),
        (
            # A condition can restrict a wildcard principal to an organization.
            '{ Effect = "Allow", Principal = "*", Action = "sts:AssumeRole", '
            'Condition = { StringEquals = { "aws:PrincipalOrgID" = "o-example" } } }',
            False,
        ),
    ],
)
def test_trust_policy_wildcard_principal(tmp_path, statement, flags):
    graph = _terraform(
        tmp_path,
        'resource "aws_iam_role" "r" {\n  name = "r"\n'
        f"  assume_role_policy = jsonencode({{ Statement = [{statement}] }})\n}}\n",
    )
    expected = ["wildcard_principal"] if flags else []
    assert _privileges(graph, "identity:iam_role:r") == expected
    assert _findings(graph)["identity:iam_role:r"]["score"] == (7 if flags else 4)


def test_data_source_trust_policy_wildcard_principal(tmp_path):
    graph = _terraform(
        tmp_path,
        """
        data "aws_iam_policy_document" "trust" {
          statement {
            actions = ["sts:AssumeRole"]
            principals {
              type        = "AWS"
              identifiers = ["*"]
            }
          }
        }
        resource "aws_iam_role" "r" {
          name               = "r"
          assume_role_policy = data.aws_iam_policy_document.trust.json
        }
        """,
    )
    assert _privileges(graph, "identity:iam_role:r") == ["wildcard_principal"]


def test_attaching_an_aws_managed_admin_policy_is_high(tmp_path):
    graph = _terraform(
        tmp_path,
        """
        resource "aws_iam_role" "r" {
          name               = "r"
          assume_role_policy = "{}"
        }
        resource "aws_iam_role_policy_attachment" "admin" {
          role       = aws_iam_role.r.name
          policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
        }
        resource "aws_iam_role_policy_attachment" "read" {
          role       = aws_iam_role.r.name
          policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
        }
        """,
    )
    findings = _findings(graph)
    admin = findings[
        "identity:iam_role:r->boundary:iam_policy:AdministratorAccess:crosses_boundary"
    ]
    assert admin["score"] == 7
    assert admin["signals"] == [
        "edge_type=crosses_boundary",
        "privilege=aws_managed_admin",
    ]
    read = findings[
        "identity:iam_role:r->boundary:iam_policy:ReadOnlyAccess:crosses_boundary"
    ]
    assert read["score"] == 4


@pytest.mark.parametrize(
    ("metadata", "signals"),
    [
        ({"privileges": "all_actions"}, []),
        ({"privileges": ["all_actions", 7, "invented"]}, ["privilege=all_actions"]),
        ({"rules": "everything"}, []),
        (None, []),
    ],
)
def test_privilege_metadata_from_an_artifact_is_validated(metadata, signals):
    """Artifacts are untrusted input and must not crash or inject signals."""
    node = Node("boundary:iam_policy:p", NodeType.BOUNDARY, "p", metadata)
    edge = Edge("identity:iam_role:r", node.id, EdgeType.CROSSES_BOUNDARY, [])
    findings = _findings(BoundaryGraph([node], [edge]))
    for finding in findings.values():
        assert [s for s in finding["signals"] if s.startswith("privilege=")] == signals
