"""References through locals and IAM data sources resolve from the source.

A local whose value is one reference or a literal stands for that value, and
a data source that names a role or a policy literally stands for that name.
Anything that Terraform has to evaluate stays a coverage gap.
"""

import json
import textwrap

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.parsers.terraform import parse_terraform_files

ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
DOCUMENT = (
    'jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject",'
    ' Resource = "*" }] })'
)
STACK = """\
resource "aws_iam_role" "app" {
  name = "app"
}

resource "aws_iam_policy" "own" {
  name   = "own"
  policy = %(document)s
}

resource "aws_lambda_function" "fn" {
  function_name = "fn"
  role          = %(role)s
}

resource "aws_iam_role_policy_attachment" "a" {
  role       = %(attach_role)s
  policy_arn = %(policy)s
}

resource "aws_iam_role_policy" "inline" {
  name   = "inline"
  role   = %(inline_role)s
  policy = %(document)s
}

resource "aws_iam_instance_profile" "vm" {
  name = "vm"
  role = %(profile_role)s
}

resource "aws_instance" "vm" {
  ami                    = "ami-1"
  instance_type          = "t3.micro"
  iam_instance_profile   = %(profile)s
  vpc_security_group_ids = [aws_security_group.app.id]
}

resource "aws_security_group" "lb" {
  name = "lb"
}

resource "aws_security_group" "app" {
  name = "app"
  ingress {
    from_port       = 8080
    to_port         = 8080
    protocol        = "tcp"
    security_groups = [%(group)s]
  }
}

resource "aws_security_group_rule" "extra" {
  type                     = "ingress"
  from_port                = 9090
  to_port                  = 9090
  protocol                 = "tcp"
  security_group_id        = %(rule_group)s
  source_security_group_id = %(rule_source)s
}
"""
DIRECT = {
    "document": DOCUMENT,
    "role": "aws_iam_role.app.arn",
    "attach_role": "aws_iam_role.app.name",
    "policy": "aws_iam_policy.own.arn",
    "inline_role": "aws_iam_role.app.id",
    "profile_role": "aws_iam_role.app.name",
    "profile": "aws_iam_instance_profile.vm.name",
    "group": "aws_security_group.lb.id",
    "rule_group": "aws_security_group.app.id",
    "rule_source": "aws_security_group.lb.id",
}


def stack(extra="", **references):
    return STACK % {**DIRECT, **references} + textwrap.dedent(extra)


def scan(root, files):
    for relative, source in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        text = source if isinstance(source, str) else json.dumps(source)
        path.write_bytes(text.encode("utf-8"))
    return parse_terraform_files(str(root))


def shape(graph):
    nodes = sorted(
        (node.id, node.type.value, node.name, json.dumps(node.metadata, sort_keys=True))
        for node in graph.nodes
    )
    edges = sorted(
        (edge.from_node, edge.to_node, edge.type.value, edge.reason or "")
        for edge in graph.edges
    )
    return nodes, edges


def gaps(graph):
    return sorted((gap.code, gap.resource) for gap in graph.coverage.gaps)


def edges(graph):
    return sorted((edge.from_node, edge.to_node) for edge in graph.edges)


def same_as_direct(tmp_path, source, direct=None):
    expected = scan(tmp_path / "direct", {"main.tf": direct or stack()})
    graph = scan(tmp_path / "other", {"main.tf": source})
    assert gaps(expected) == []
    assert gaps(graph) == []
    assert shape(graph) == shape(expected)
    assert graph.coverage.status == "complete"
    return graph


# The case of the issue.

REPRODUCTION = """\
resource "aws_iam_role" "app" {
  name = "app"
}

locals {
  role = aws_iam_role.app.arn
}

data "aws_iam_policy" "admin" {
  arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_lambda_function" "fn" {
  function_name = "fn"
  role          = local.role
}

resource "aws_iam_role_policy_attachment" "a" {
  role       = aws_iam_role.app.name
  policy_arn = data.aws_iam_policy.admin.arn
}
"""


def test_reproduction_is_complete_with_both_relationships(tmp_path):
    graph = scan(tmp_path, {"main.tf": REPRODUCTION})

    assert gaps(graph) == []
    assert graph.coverage.status == "complete"
    assert ("workload:lambda:fn", "identity:iam_role:app") in edges(graph)
    assert (
        "identity:iam_role:app",
        "boundary:iam_policy:AdministratorAccess",
    ) in edges(graph)
    policy = {node.id: node for node in graph.nodes}[
        "boundary:iam_policy:AdministratorAccess"
    ]
    assert policy.metadata["privileges"] == ["aws_managed_admin"]


def test_reproduction_passes_the_complete_coverage_check(tmp_path):
    (tmp_path / "stack").mkdir()
    (tmp_path / "stack" / "main.tf").write_bytes(REPRODUCTION.encode("utf-8"))
    result = CliRunner().invoke(
        app,
        ["scan", "--path", str(tmp_path / "stack"), "--out", str(tmp_path / "out")]
        + ["--require-complete"],
    )
    assert result.exit_code == 0, result.output
    assert "Scan coverage: complete (1 inputs, 0 gaps)" in result.output


def test_reproduction_reads_the_same_in_the_json_syntax(tmp_path):
    expected = scan(tmp_path / "tf", {"main.tf": REPRODUCTION})
    resources = {
        "aws_iam_role": {"app": {"name": "app"}},
        "aws_lambda_function": {"fn": {"function_name": "fn", "role": "${local.role}"}},
        "aws_iam_role_policy_attachment": {
            "a": {
                "role": "${aws_iam_role.app.name}",
                "policy_arn": "${data.aws_iam_policy.admin.arn}",
            }
        },
    }
    data = {"aws_iam_policy": {"admin": {"arn": ADMIN}}}
    for name, local_blocks in (
        ("object", {"role": "${aws_iam_role.app.arn}"}),
        ("array", [{"other": "x"}, {"role": "${aws_iam_role.app.arn}"}]),
    ):
        document = {"locals": local_blocks, "data": data, "resource": resources}
        graph = scan(tmp_path / name, {"main.tf.json": document})
        assert shape(graph) == shape(expected), name
        assert gaps(graph) == [], name


# Locals.


@pytest.mark.parametrize(
    "argument,value",
    [(name, value) for name, value in DIRECT.items() if name != "document"],
)
def test_local_that_holds_a_reference_stands_for_it(tmp_path, argument, value):
    source = stack(f"\nlocals {{\n  it = {value}\n}}\n", **{argument: "local.it"})
    same_as_direct(tmp_path, source)


def test_local_is_followed_through_other_locals(tmp_path):
    extra = """
        locals {
          first  = local.second
          second = local.third
        }
        locals {
          third = aws_iam_role.app.arn
        }
        """
    same_as_direct(tmp_path, stack(extra, role="local.first"))


def test_local_of_another_file_of_the_directory_is_followed(tmp_path):
    expected = scan(tmp_path / "direct", {"main.tf": stack()})
    graph = scan(
        tmp_path / "other",
        {
            "main.tf": stack(role="local.role"),
            "locals.tf": "locals {\n  role = aws_iam_role.app.arn\n}\n",
        },
    )
    assert shape(graph) == shape(expected)
    assert gaps(graph) == []


def test_declarations_of_a_later_file_are_followed(tmp_path):
    expected = scan(tmp_path / "direct", {"a.tf": stack(policy=f'"{ADMIN}"')})
    graph = scan(
        tmp_path / "other",
        {
            "a.tf": stack(role="local.role", policy="data.aws_iam_policy.admin.arn"),
            "z.tf": "locals {\n  role = aws_iam_role.app.arn\n}\n"
            f'data "aws_iam_policy" "admin" {{\n  arn = "{ADMIN}"\n}}\n',
        },
    )
    assert shape(graph) == shape(expected)
    assert gaps(graph) == []


def test_local_of_another_directory_is_not_followed(tmp_path):
    graph = scan(
        tmp_path,
        {
            "main.tf": stack(role="local.role"),
            "other/locals.tf": "locals {\n  role = aws_iam_role.app.arn\n}\n",
        },
    )
    assert gaps(graph) == [("terraform.workload_role_unresolved", "fn")]


@pytest.mark.parametrize(
    "literal",
    [
        '"deploy"',
        '"arn:aws:iam::123456789012:role/deploy"',
        '"arn:aws:iam::${var.account}:role/deploy"',
        '"arn:${data.aws_partition.current.partition}:iam::123456789012:role/path/deploy"',
    ],
)
def test_local_that_holds_a_literal_role_stands_for_it(tmp_path, literal):
    source = stack(f"\nlocals {{\n  it = {literal}\n}}\n", role="local.it")
    graph = same_as_direct(tmp_path, source, stack(role=literal))
    assert ("workload:lambda:fn", "identity:iam_role:deploy") in edges(graph)


def test_local_that_holds_a_managed_policy_keeps_its_flag(tmp_path):
    source = stack(f'\nlocals {{\n  it = "{ADMIN}"\n}}\n', policy="local.it")
    graph = same_as_direct(tmp_path, source, stack(policy=f'"{ADMIN}"'))
    policy = {node.id: node for node in graph.nodes}[
        "boundary:iam_policy:AdministratorAccess"
    ]
    assert policy.metadata["privileges"] == ["aws_managed_admin"]


UNKNOWN_LOCALS = [
    "it = var.role",
    "it = module.iam.role_arn",
    'it = join("", [aws_iam_role.app.arn])',
    "it = var.blue ? aws_iam_role.app.arn : aws_iam_role.app.arn",
    "it = [aws_iam_role.app.arn]",
    "it = { arn = aws_iam_role.app.arn }",
    "it = 5",
    "it = true",
    "it = null",
    "it = local.it",
    "it = local.other\n  other = local.it",
    "it = local.missing",
    'it = "${aws_iam_role.app.arn}-x"',
    "it = aws_iam_role.missing.arn",
    "it = data.aws_iam_role.missing.arn",
    "it = aws_iam_role.app.arn\n}\nlocals {\n  it = aws_iam_role.other.arn",
    "other = aws_iam_role.app.arn",
]


@pytest.mark.parametrize("definition", UNKNOWN_LOCALS)
def test_local_that_terraform_must_evaluate_is_a_gap(tmp_path, definition):
    declared = '\nresource "aws_iam_role" "other" {\n  name = "other"\n}\n'
    unknown = scan(tmp_path / "var", {"main.tf": stack(declared, role="var.role")})
    source = stack(f"{declared}\nlocals {{\n  {definition}\n}}\n", role="local.it")
    graph = scan(tmp_path / "local", {"main.tf": source})

    assert gaps(unknown) == [("terraform.workload_role_unresolved", "fn")]
    assert gaps(graph) == gaps(unknown)
    assert shape(graph) == shape(unknown)


@pytest.mark.parametrize(
    "reference",
    [
        'local.it["blue"]',
        "local.it[0]",
        "local.it.arn",
        '"${local.it}-x"',
        '"prefix/${local.it}"',
        "local.it != null ? local.it : local.it",
        "locals.it",
        "local.It",
    ],
)
def test_use_of_a_local_that_is_not_the_local_itself_is_a_gap(tmp_path, reference):
    extra = "\nlocals {\n  it = aws_iam_role.app.arn\n}\n"
    graph = scan(tmp_path, {"main.tf": stack(extra, role=reference)})
    assert gaps(graph) == [("terraform.workload_role_unresolved", "fn")]
    assert ("workload:lambda:fn", "identity:iam_role:app") not in edges(graph)


def test_local_defined_twice_alike_is_followed(tmp_path):
    extra = """
        locals {
          it = aws_iam_role.app.arn
        }
        locals {
          it = aws_iam_role.app.arn
        }
        """
    same_as_direct(tmp_path, stack(extra, role="local.it"))


@pytest.mark.parametrize(
    "argument,code,resource",
    [
        ("attach_role", "terraform.iam_attachment_unresolved", "a"),
        ("policy", "terraform.iam_attachment_unresolved", "a"),
        ("inline_role", "terraform.iam_inline_role_unresolved", "inline"),
        ("profile", "terraform.workload_role_unresolved", "vm"),
    ],
)
def test_unknown_local_is_the_gap_of_its_argument(tmp_path, argument, code, resource):
    source = stack("\nlocals {\n  it = var.value\n}\n", **{argument: "local.it"})
    graph = scan(tmp_path, {"main.tf": source})
    assert (code, resource) in gaps(graph)
    assert graph.coverage.status == "incomplete"


# Data sources.


@pytest.mark.parametrize("attribute", ["arn", "id", "name"])
@pytest.mark.parametrize(
    "reference", ["data.aws_iam_policy.admin.%s", "data.aws_iam_policy.admin[0].%s"]
)
def test_policy_data_source_with_a_literal_arn_is_that_policy(
    tmp_path, reference, attribute
):
    extra = f'\ndata "aws_iam_policy" "admin" {{\n  arn = "{ADMIN}"\n}}\n'
    source = stack(extra, policy=reference % attribute)
    graph = same_as_direct(tmp_path, source, stack(policy=f'"{ADMIN}"'))
    assert (
        "identity:iam_role:app",
        "boundary:iam_policy:AdministratorAccess",
    ) in edges(graph)


@pytest.mark.parametrize(
    "name,flags",
    [
        ("AdministratorAccess", ["aws_managed_admin"]),
        ("PowerUserAccess", ["aws_managed_admin"]),
        ("AmazonS3FullAccess", ["service_wildcard"]),
        ("ReadOnlyAccess", None),
        ("team-deploy", None),
    ],
)
def test_policy_data_source_by_name_is_read_as_the_managed_policy(
    tmp_path, name, flags
):
    extra = f'\ndata "aws_iam_policy" "it" {{\n  name = "{name}"\n}}\n'
    graph = scan(
        tmp_path, {"main.tf": stack(extra, policy="data.aws_iam_policy.it.arn")}
    )

    assert gaps(graph) == []
    policy = {node.id: node for node in graph.nodes}[f"boundary:iam_policy:{name}"]
    assert (policy.metadata or {}).get("privileges") == flags
    assert ("identity:iam_role:app", f"boundary:iam_policy:{name}") in edges(graph)


def test_policy_data_source_by_a_name_in_a_local_keeps_the_flag(tmp_path):
    extra = """
        locals {
          name = "AdministratorAccess"
        }
        data "aws_iam_policy" "it" {
          name = local.name
        }
        """
    source = stack(extra, policy="data.aws_iam_policy.it.arn")
    graph = same_as_direct(tmp_path, source, stack(policy=f'"{ADMIN}"'))
    assert (
        "identity:iam_role:app",
        "boundary:iam_policy:AdministratorAccess",
    ) in edges(graph)


def test_bare_policy_name_that_is_not_looked_up_carries_no_flag(tmp_path):
    # Only a data source looks a policy up by its name.
    extra = '\nlocals {\n  it = "AdministratorAccess"\n}\n'
    graph = scan(tmp_path, {"main.tf": stack(extra, policy="local.it")})
    policy = {node.id: node for node in graph.nodes}[
        "boundary:iam_policy:AdministratorAccess"
    ]
    assert (policy.metadata or {}).get("privileges") is None


def test_policy_data_source_with_an_arn_is_not_read_by_its_name(tmp_path):
    extra = """
        data "aws_iam_policy" "it" {
          name = "AdministratorAccess"
          arn  = "arn:aws:iam::123456789012:policy/team"
        }
        """
    graph = scan(
        tmp_path, {"main.tf": stack(extra, policy="data.aws_iam_policy.it.arn")}
    )
    assert gaps(graph) == []
    assert ("identity:iam_role:app", "boundary:iam_policy:team") in edges(graph)
    assert "boundary:iam_policy:AdministratorAccess" not in {
        node.id for node in graph.nodes
    }


def test_policy_data_source_through_a_local_is_followed(tmp_path):
    extra = f"""
        locals {{
          policy = data.aws_iam_policy.admin.arn
          arn    = "{ADMIN}"
        }}
        data "aws_iam_policy" "admin" {{
          arn = local.arn
        }}
        """
    same_as_direct(
        tmp_path, stack(extra, policy="local.policy"), stack(policy=f'"{ADMIN}"')
    )


@pytest.mark.parametrize("attribute", ["arn", "id", "name"])
@pytest.mark.parametrize(
    "argument", ["role", "attach_role", "inline_role", "profile_role"]
)
def test_role_data_source_with_a_literal_name_is_that_role(
    tmp_path, argument, attribute
):
    extra = '\ndata "aws_iam_role" "deploy" {\n  name = "deploy"\n}\n'
    source = stack(extra, **{argument: f"data.aws_iam_role.deploy.{attribute}"})
    graph = same_as_direct(tmp_path, source, stack(**{argument: '"deploy"'}))
    assert "identity:iam_role:deploy" in {node.id for node in graph.nodes}


UNKNOWN_POLICY_DATA = [
    ('data "aws_iam_policy" "it" {\n  arn = var.arn\n}', "data.aws_iam_policy.it.arn"),
    (
        'data "aws_iam_policy" "it" {\n  name = var.name\n}',
        "data.aws_iam_policy.it.arn",
    ),
    (
        'data "aws_iam_policy" "it" {\n  name = "team-${var.env}"\n}',
        "data.aws_iam_policy.it.arn",
    ),
    (
        'data "aws_iam_policy" "it" {\n  path_prefix = "/team/"\n}',
        "data.aws_iam_policy.it.arn",
    ),
    ('data "aws_iam_policy" "it" {\n}', "data.aws_iam_policy.it.arn"),
    (
        f'data "aws_iam_policy" "it" {{\n  arn = "{ADMIN}"\n}}',
        "data.aws_iam_policy.it.policy",
    ),
    (
        f'data "aws_iam_policy" "it" {{\n  arn = "{ADMIN}"\n}}',
        "data.aws_iam_policy.other.arn",
    ),
    (
        f'data "aws_iam_policy" "it" {{\n  arn = "{ADMIN}"\n}}',
        "data.aws_iam_policy.it.arn.x",
    ),
    (
        f'data "aws_iam_policy" "it" {{\n  arn = "{ADMIN}"\n}}',
        '"${data.aws_iam_policy.it.arn}/x"',
    ),
    (
        f'data "aws_iam_policy" "it" {{\n  arn = "{ADMIN}"\n}}\n'
        'data "aws_iam_policy" "it" {\n  arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"\n}',
        "data.aws_iam_policy.it.arn",
    ),
    (
        'data "aws_iam_role" "it" {\n  name = "AdministratorAccess"\n}',
        "data.aws_iam_policy.it.arn",
    ),
    (
        'data "aws_iam_policy_document" "it" {\n  statement {\n    actions = ["*"]\n'
        '    resources = ["*"]\n  }\n}',
        "data.aws_iam_policy_document.it.json",
    ),
    (
        'data "aws_caller_identity" "it" {\n}',
        "data.aws_caller_identity.it.arn",
    ),
]


@pytest.mark.parametrize("declaration,reference", UNKNOWN_POLICY_DATA)
def test_policy_data_source_that_is_not_literal_is_a_gap(
    tmp_path, declaration, reference
):
    unknown = scan(tmp_path / "var", {"main.tf": stack(policy="var.policy")})
    graph = scan(
        tmp_path / "data",
        {"main.tf": stack(f"\n{declaration}\n", policy=reference)},
    )

    assert gaps(unknown) == [("terraform.iam_attachment_unresolved", "a")]
    assert gaps(graph) == gaps(unknown)
    assert shape(graph) == shape(unknown)


@pytest.mark.parametrize(
    "declaration,reference",
    [
        (
            'data "aws_iam_role" "it" {\n  name = var.name\n}',
            "data.aws_iam_role.it.arn",
        ),
        ('data "aws_iam_role" "it" {\n}', "data.aws_iam_role.it.arn"),
        (
            'data "aws_iam_role" "it" {\n  name = "deploy"\n}',
            "data.aws_iam_role.it.assume_role_policy",
        ),
        (
            'data "aws_iam_role" "it" {\n  name = "deploy"\n}\n'
            'data "aws_iam_role" "it" {\n  name = "admin"\n}',
            "data.aws_iam_role.it.arn",
        ),
        (
            'data "aws_iam_policy" "it" {\n  name = "deploy"\n}',
            "data.aws_iam_role.it.arn",
        ),
        (
            'data "aws_iam_roles" "it" {\n  name_regex = "deploy"\n}',
            "data.aws_iam_roles.it.arns",
        ),
    ],
)
def test_role_data_source_that_is_not_literal_is_a_gap(
    tmp_path, declaration, reference
):
    unknown = scan(tmp_path / "var", {"main.tf": stack(role="var.role")})
    graph = scan(
        tmp_path / "data", {"main.tf": stack(f"\n{declaration}\n", role=reference)}
    )

    assert gaps(unknown) == [("terraform.workload_role_unresolved", "fn")]
    assert gaps(graph) == gaps(unknown)
    assert shape(graph) == shape(unknown)


@pytest.mark.parametrize(
    "argument,reference,extra",
    [
        ("role", "data.aws_iam_policy.it.arn", ""),
        ("role", "local.it", "locals {\n  it = data.aws_iam_policy.it.arn\n}"),
        ("policy", "data.aws_iam_role.it.arn", ""),
        ("policy", "local.it", "locals {\n  it = data.aws_iam_role.it.arn\n}"),
        ("profile", "data.aws_iam_role.it.name", ""),
        ("group", "data.aws_iam_policy.it.id", ""),
    ],
)
def test_data_source_of_the_other_kind_is_a_gap(tmp_path, argument, reference, extra):
    declared = (
        f'\ndata "aws_iam_policy" "it" {{\n  arn = "{ADMIN}"\n}}\n'
        'data "aws_iam_role" "it" {\n  name = "deploy"\n}\n' + extra + "\n"
    )
    unknown = scan(tmp_path / "var", {"main.tf": stack(**{argument: "var.it"})})
    graph = scan(
        tmp_path / "data", {"main.tf": stack(declared, **{argument: reference})}
    )

    assert gaps(unknown) != []
    assert gaps(graph) == gaps(unknown)
    assert shape(graph) == shape(unknown)


@pytest.mark.parametrize(
    "argument,reference,declaration",
    [
        (
            "group",
            "data.aws_iam_policy.it.id",
            'data "aws_iam_policy" "it" {\n  arn = aws_security_group.lb.id\n}',
        ),
        (
            "rule_source",
            "data.aws_iam_role.it.id",
            'data "aws_iam_role" "it" {\n  name = aws_security_group.lb.id\n}',
        ),
        (
            "profile",
            "data.aws_iam_role.it.name",
            'data "aws_iam_role" "it" {\n  name = aws_iam_instance_profile.vm.name\n}',
        ),
        (
            "profile",
            "data.aws_iam_policy.it.name",
            'data "aws_iam_policy" "it" {\n  name = aws_iam_instance_profile.vm.name\n}',
        ),
    ],
)
def test_iam_data_source_is_followed_only_to_a_role_or_policy(
    tmp_path, argument, reference, declaration
):
    # Its argument names a declared group or profile, which the lookup of a
    # role or a policy cannot return.
    unknown = scan(tmp_path / "var", {"main.tf": stack(**{argument: "var.it"})})
    graph = scan(
        tmp_path / "data",
        {"main.tf": stack(f"\n{declaration}\n", **{argument: reference})},
    )
    assert gaps(unknown) != []
    assert gaps(graph) == gaps(unknown)
    assert shape(graph) == shape(unknown)


def test_local_that_is_not_declared_names_no_instance_profile(tmp_path):
    # What stands for an unknown local is never read as the name of a profile.
    profile = """
        resource "aws_iam_instance_profile" "None" {
          name = "None"
          role = aws_iam_role.app.name
        }
        """
    for reference, extra in (
        ("local.missing", ""),
        ("local.it", "\nlocals {\n  it = null\n}\n"),
    ):
        graph = scan(
            tmp_path / reference, {"main.tf": stack(profile + extra, profile=reference)}
        )
        assert ("terraform.workload_role_unresolved", "vm") in gaps(graph), reference
        assert ("workload:ec2:vm", "identity:iam_role:app") not in edges(graph)


def test_long_chain_of_locals_is_followed(tmp_path):
    chain = "".join(f"  l{index} = local.l{index + 1}\n" for index in range(3000))
    extra = f"\nlocals {{\n{chain}  l3000 = aws_iam_role.app.arn\n}}\n"
    same_as_direct(tmp_path, stack(extra, role="local.l0"))


def test_managed_policies_of_a_role_follow_locals_and_data_sources(tmp_path):
    role = """
        resource "aws_iam_role" "ops" {
          name                = "ops"
          managed_policy_arns = [%s]
        }
        """
    extra = f"""
        locals {{
          own = aws_iam_policy.own.arn
        }}
        data "aws_iam_policy" "admin" {{
          arn = "{ADMIN}"
        }}
        """
    direct = stack(role % f'aws_iam_policy.own.arn, "{ADMIN}"')
    source = stack(role % "local.own, data.aws_iam_policy.admin.arn" + extra)
    graph = same_as_direct(tmp_path, source, direct)
    assert (
        "identity:iam_role:ops",
        "boundary:iam_policy:AdministratorAccess",
    ) in edges(graph)

    whole = stack(
        role % "local.all" + "\nlocals {\n  all = [aws_iam_policy.own.arn]\n}\n"
    )
    graph = scan(
        tmp_path / "whole", {"main.tf": whole.replace("[local.all]", "local.all")}
    )
    assert gaps(graph) != []
    assert ("identity:iam_role:ops", "boundary:iam_policy:own") not in edges(graph)


def test_data_source_of_another_directory_is_not_followed(tmp_path):
    graph = scan(
        tmp_path,
        {
            "main.tf": stack(policy="data.aws_iam_policy.admin.arn"),
            "other/data.tf": f'data "aws_iam_policy" "admin" {{\n  arn = "{ADMIN}"\n}}\n',
        },
    )
    assert gaps(graph) == [("terraform.iam_attachment_unresolved", "a")]


def test_role_data_source_is_no_security_group(tmp_path):
    extra = '\ndata "aws_iam_role" "lb" {\n  name = "lb"\n}\n'
    direct = scan(tmp_path / "var", {"main.tf": stack(group="var.group")})
    graph = scan(
        tmp_path / "data",
        {"main.tf": stack(extra, group="data.aws_iam_role.lb.id")},
    )
    assert shape(graph) == shape(direct)
    assert gaps(graph) == gaps(direct) != []


def test_security_group_of_a_datastore_follows_a_local(tmp_path):
    database = """
        resource "aws_db_instance" "db" {
          identifier             = "db"
          engine                 = "postgres"
          publicly_accessible    = false
          vpc_security_group_ids = [%s]
        }
        """
    extra = "\nlocals {\n  group = aws_security_group.app.id\n}\n"
    direct = stack(database % "aws_security_group.app.id")
    graph = same_as_direct(tmp_path, stack(database % "local.group" + extra), direct)
    assert [node.id for node in graph.nodes if node.id.startswith("datastore:")]

    unknown = scan(tmp_path / "var", {"main.tf": stack(database % "var.group")})
    assert gaps(unknown) != []


# The documentation.


def test_documentation_describes_what_resolves():
    from pathlib import Path

    readme = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")
    section = readme[readme.index("### Terraform references") :]
    section = section[: section.index("\n### ", 10)]
    for phrase in ("`local.", "`data.aws_iam_policy.", "`data.aws_iam_role."):
        assert phrase in section
    assert "a variable, a local, a\nmodule output, a data source" not in readme
    assert "issues/25" not in readme
