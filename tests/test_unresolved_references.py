"""A Terraform reference that cannot be resolved is a coverage gap, not a node."""

import textwrap

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.parsers.terraform import parse_terraform_files

WORKLOAD = "terraform.workload_role_unresolved"
ATTACHMENT = "terraform.iam_attachment_unresolved"
INLINE = "terraform.iam_inline_role_unresolved"

ROLE = """
resource "aws_iam_role" "app" {
  name = "app"
}
"""
POLICY = """
resource "aws_iam_policy" "p" {
  name   = "p"
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "*" }] })
}
"""


def _write(root, files):
    for relative, source in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(textwrap.dedent(source).encode("utf-8"))
    return root


def _terraform(tmp_path, source):
    return parse_terraform_files(str(_write(tmp_path, {"main.tf": source})))


def _ids(graph):
    return sorted(node.id for node in graph.nodes)


def _edges(graph):
    return sorted((edge.from_node, edge.to_node) for edge in graph.edges)


def _codes(graph):
    return sorted(gap.code for gap in graph.coverage.gaps)


def _lambda(role):
    return f"""
    resource "aws_lambda_function" "fn" {{
      function_name = "fn"
      role          = {role}
    }}
    """


def _attachment(role, policy):
    return f"""
    resource "aws_iam_role_policy_attachment" "a" {{
      role       = {role}
      policy_arn = {policy}
    }}
    """


REPRODUCTION = _lambda("var.role_arn") + _attachment(
    "module.iam.role_name", "data.aws_iam_policy.admin.arn"
)


def test_unresolved_references_are_gaps_and_create_no_nodes(tmp_path):
    graph = _terraform(tmp_path, REPRODUCTION)

    assert _ids(graph) == ["workload:lambda:fn"]
    assert _edges(graph) == []
    assert sorted(
        (gap.code, gap.resource, gap.message) for gap in graph.coverage.gaps
    ) == [
        (ATTACHMENT, "a", "IAM policy attachment policy is unresolved"),
        (ATTACHMENT, "a", "IAM policy attachment role is unresolved"),
        (WORKLOAD, "fn", "Workload IAM role or instance profile is unresolved"),
    ]


def test_require_complete_refuses_unresolved_references(tmp_path):
    _write(tmp_path / "src", {"main.tf": REPRODUCTION})

    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--path",
            str(tmp_path / "src"),
            "--out",
            str(tmp_path / "out"),
            "--require-complete",
        ],
    )

    assert result.exit_code == 1
    assert "Scan coverage: incomplete (1 inputs, 3 gaps)" in result.output


@pytest.mark.parametrize(
    "role",
    [
        "var.role_arn",
        "module.iam.role_arn",
        "data.aws_iam_role.shared.arn",
        "local.role",
        '"${var.prefix}-role"',
        '"arn:aws:iam::111122223333:role/${var.name}"',
        # Not declared in this directory.
        "aws_iam_role.missing.arn",
        # Expressions that only mention a declared role.
        "one(aws_iam_role.app[*].arn)",
        "local.shared ? var.role_arn : aws_iam_role.app.arn",
        'aws_iam_role.app.arn == "" ? var.role_arn : aws_iam_role.app.arn',
    ],
)
def test_unresolved_workload_role_is_a_gap(tmp_path, role):
    graph = _terraform(tmp_path, ROLE + _lambda(role))

    assert _ids(graph) == ["identity:iam_role:app", "workload:lambda:fn"]
    assert _edges(graph) == []
    assert _codes(graph) == [WORKLOAD]


@pytest.mark.parametrize(
    ("role", "node_id"),
    [
        ('"arn:aws:iam::111122223333:role/deploy"', "identity:iam_role:deploy"),
        (
            '"arn:aws:iam::111122223333:role/service-role/deploy"',
            "identity:iam_role:deploy",
        ),
        # The account or partition is often interpolated. The name is literal.
        (
            '"arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/deploy"',
            "identity:iam_role:deploy",
        ),
        (
            '"arn:${data.aws_partition.current.partition}:iam::111122223333:role/deploy"',
            "identity:iam_role:deploy",
        ),
        # A quoted string is a literal even when it reads like a reference.
        ('"var.role_arn"', "identity:iam_role:var.role_arn"),
    ],
)
def test_literal_workload_role_still_resolves(tmp_path, role, node_id):
    graph = _terraform(tmp_path, _lambda(role))

    assert _edges(graph) == [("workload:lambda:fn", node_id)]
    assert graph.coverage.gaps == ()


@pytest.mark.parametrize(
    "role",
    [
        "aws_iam_role.app.arn",
        "aws_iam_role.app.name",
        "aws_iam_role.app[0].arn",
        'aws_iam_role.app["blue"].arn',
        "aws_iam_role.app[each.key].arn",
        "aws_iam_role.app[count.index].name",
        '"${aws_iam_role.app.arn}"',
    ],
)
def test_reference_to_a_declared_role_resolves(tmp_path, role):
    graph = _terraform(tmp_path, ROLE + _lambda(role))

    assert _edges(graph) == [("workload:lambda:fn", "identity:iam_role:app")]
    assert graph.coverage.gaps == ()


def test_literal_role_name_in_an_attachment_still_resolves(tmp_path):
    graph = _terraform(
        tmp_path,
        _attachment('"deploy"', '"arn:aws:iam::aws:policy/ReadOnlyAccess"'),
    )

    assert _edges(graph) == [
        ("identity:iam_role:deploy", "boundary:iam_policy:ReadOnlyAccess")
    ]
    assert graph.coverage.gaps == ()


@pytest.mark.parametrize(
    "policy",
    ["aws_iam_policy.p.arn", "aws_iam_policy.p[0].arn", 'aws_iam_policy.p["a"].arn'],
)
def test_reference_to_a_declared_policy_resolves(tmp_path, policy):
    graph = _terraform(
        tmp_path, ROLE + POLICY + _attachment("aws_iam_role.app.name", policy)
    )

    assert _edges(graph) == [("identity:iam_role:app", "boundary:iam_policy:p")]
    assert graph.coverage.gaps == ()


@pytest.mark.parametrize(
    "policy",
    [
        "var.policy_arn",
        "data.aws_iam_policy.admin.arn",
        "module.iam.policy_arn",
        '"arn:aws:iam::aws:policy/${var.policy_name}"',
        "aws_iam_policy.missing.arn",
        "aws_iam_role.app.arn",
    ],
)
def test_unresolved_policy_keeps_the_role_and_records_one_gap(tmp_path, policy):
    graph = _terraform(tmp_path, ROLE + _attachment("aws_iam_role.app.name", policy))

    assert _ids(graph) == ["identity:iam_role:app"]
    assert _edges(graph) == []
    assert [(gap.code, gap.message) for gap in graph.coverage.gaps] == [
        (ATTACHMENT, "IAM policy attachment policy is unresolved")
    ]


def test_unresolved_role_of_an_attachment_creates_no_policy_node(tmp_path):
    graph = _terraform(
        tmp_path,
        _attachment("var.role_name", '"arn:aws:iam::aws:policy/AdministratorAccess"'),
    )

    assert _ids(graph) == []
    assert [(gap.code, gap.message) for gap in graph.coverage.gaps] == [
        (ATTACHMENT, "IAM policy attachment role is unresolved")
    ]


def test_managed_admin_policy_with_an_interpolated_partition_is_flagged(tmp_path):
    graph = _terraform(
        tmp_path,
        ROLE
        + _attachment(
            "aws_iam_role.app.name",
            '"arn:${data.aws_partition.current.partition}:iam::aws:policy/AdministratorAccess"',
        ),
    )

    nodes = {node.id: node.metadata for node in graph.nodes}
    assert nodes["boundary:iam_policy:AdministratorAccess"] == {
        "privileges": ["aws_managed_admin"]
    }
    assert graph.coverage.gaps == ()


def test_unresolved_role_of_an_inline_policy_is_a_gap(tmp_path):
    graph = _terraform(
        tmp_path,
        """
        resource "aws_iam_role_policy" "inline" {
          name   = "inline"
          role   = var.role_id
          policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
        }
        """,
    )

    assert _ids(graph) == []
    assert _codes(graph) == [INLINE]


def test_unresolved_role_of_an_instance_profile_is_a_gap(tmp_path):
    graph = _terraform(
        tmp_path,
        """
        resource "aws_iam_instance_profile" "p" {
          name = "p"
          role = var.role_name
        }
        resource "aws_instance" "vm" {
          iam_instance_profile = aws_iam_instance_profile.p.name
        }
        """,
    )

    assert _ids(graph) == ["identity:iam_profile:p", "workload:ec2:vm"]
    assert _edges(graph) == []
    assert _codes(graph) == [WORKLOAD]


def test_directories_do_not_share_a_node_for_one_expression(tmp_path):
    graph = parse_terraform_files(
        str(
            _write(
                tmp_path,
                {
                    "dev/main.tf": _lambda("var.role_arn"),
                    "prod/main.tf": _lambda("var.role_arn"),
                },
            )
        )
    )

    assert _ids(graph) == ["workload:lambda:dev/fn", "workload:lambda:prod/fn"]
    assert sorted((gap.code, gap.file) for gap in graph.coverage.gaps) == [
        (WORKLOAD, "dev/main.tf"),
        (WORKLOAD, "prod/main.tf"),
    ]


def _group_rule(source):
    return f"""
    resource "aws_security_group" "app" {{
      name = "app"
    }}
    resource "aws_security_group" "db" {{
      name = "db"
      ingress {{
        from_port       = 5432
        to_port         = 5432
        protocol        = "tcp"
        security_groups = [{source}]
      }}
    }}
    """


@pytest.mark.parametrize(
    "source",
    [
        "aws_security_group.app.id",
        "aws_security_group.app[0].id",
        'aws_security_group.app["a"].id',
    ],
)
def test_reference_to_a_declared_security_group_resolves(tmp_path, source):
    graph = _terraform(tmp_path, _group_rule(source))

    assert _edges(graph) == [("boundary:app", "boundary:db")]
    assert graph.coverage.gaps == ()


@pytest.mark.parametrize(
    "source",
    [
        "var.group_id",
        # An expression that only mentions a declared group is not that group.
        'aws_security_group.app.id == "" ? var.group_id : aws_security_group.app.id',
        "coalesce(aws_security_group.app.id, var.group_id)",
        # A quoted string is an ID, not a reference.
        '"aws_security_group.app.id"',
    ],
)
def test_expression_that_is_not_one_reference_is_a_gap(tmp_path, source):
    graph = _terraform(tmp_path, _group_rule(source))

    assert _edges(graph) == []
    assert _codes(graph) == ["terraform.security_group_peer_unresolved"]


def test_no_node_is_named_after_an_expression(tmp_path):
    graph = _terraform(
        tmp_path,
        _lambda("var.role_arn")
        + _attachment("local.role", "module.iam.policy_arn")
        + _attachment("data.aws_iam_role.x.name", "var.policy"),
    )

    assert not [
        node.id
        for node in graph.nodes
        if any(text in node.id for text in ("var.", "local.", "module.", "data.", "$"))
    ]
