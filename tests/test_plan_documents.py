"""Policy documents that a plan does not know until apply.

A document that takes the ARN of a resource that the same plan creates is
unknown as a whole. With --terraform-configuration it is read from the files,
with every value that the plan knows from the plan.

resolved_cases/unknown-policies.plan.json was written by Terraform 1.17.3 with
version 6.75.0 of the AWS provider from the directory beside it, without an
account and with -var stage=prod.
"""

import json
import re
from pathlib import Path

import pytest

from boundarydiff.parsers.terraform_configuration import PlanConfiguration
from boundarydiff.parsers.terraform_plan import parse_terraform_plan

CASES = Path(__file__).resolve().parent / "resolved_cases"
PLAN = CASES / "unknown-policies.plan.json"
STACK = CASES / "unknown-policies"

UNAVAILABLE = "terraform.plan_value_unavailable"
UNKNOWN = "Planned field policy is unknown or sensitive"
IN_PART = (
    "Planned field policy is unknown until apply, and the configuration "
    "directory does not show all of it"
)
LEDGER = "datastore:aws_s3_bucket:ledger"
LOGS = "datastore:aws_opensearchserverless_collection:logs"
OWN = 'datastore:aws_s3_bucket:module.grant["x"].aws_s3_bucket.own'
POLICY = "boundary:iam_policy:"


def gaps(graph):
    return sorted((gap.resource, gap.code, gap.message) for gap in graph.coverage.gaps)


def related(graph):
    return sorted(
        (edge.from_node, edge.to_node, edge.type.value)
        for edge in graph.edges
        if edge.type.value in ("reads", "writes")
    )


def everything(graph):
    return repr((graph.nodes, graph.edges, graph.coverage))


def node(graph, node_id):
    (found,) = [item for item in graph.nodes if item.id == node_id]
    return found


# The plan that Terraform wrote.


def test_documents_are_read_from_the_files():
    graph = parse_terraform_plan(PLAN, PlanConfiguration(STACK))

    assert related(graph) == sorted(
        [
            (f"{POLICY}read", LEDGER, "reads"),
            (f"{POLICY}write", LEDGER, "writes"),
            (f"{POLICY}write", "datastore:aws_s3_bucket:shared", "reads"),
            (f"{POLICY}text", LEDGER, "writes"),
            (f'{POLICY}aws_iam_policy.each["a"]', LEDGER, "reads"),
            (f'{POLICY}aws_iam_policy.each["b"]', LEDGER, "reads"),
            (f'{POLICY}module.grant["x"].aws_iam_policy.this', LEDGER, "writes"),
            (f'{POLICY}module.grant["x"].aws_iam_policy.this', OWN, "writes"),
            ("boundary:iam_policy_inline:app:block", LEDGER, "reads"),
            ("identity:iam_role:app", LEDGER, "reads"),
            ("identity:iam_role:app", LOGS, "reads"),
        ]
    )
    assert gaps(graph) == [
        (
            "aws_iam_policy.chosen",
            "terraform.iam_policy_unresolved",
            "IAM policy document cannot be evaluated from the plan",
        ),
        ("aws_iam_policy.chosen", UNAVAILABLE, IN_PART),
        ("aws_iam_policy.secret", UNAVAILABLE, UNKNOWN),
        ("aws_iam_role_policy.secret", UNAVAILABLE, UNKNOWN),
    ]


def test_values_that_the_plan_knows_come_from_it():
    """The default of the variable is another one."""
    graph = parse_terraform_plan(PLAN, PlanConfiguration(STACK))
    (statement,) = node(graph, f"{POLICY}read").metadata["policy_statements"]

    assert statement["Action"] == ["s3:GetObject", "s3:ListBucket"]
    assert statement["Resource"] == [
        "${aws_s3_bucket.ledger.arn}",
        "${aws_s3_bucket.ledger.arn}/prod/data/*",
    ]


def test_collection_is_in_the_groups_of_an_endpoint_that_the_plan_creates():
    graph = parse_terraform_plan(PLAN, PlanConfiguration(STACK))

    assert ("boundary:search", LOGS) in {
        (edge.from_node, edge.to_node) for edge in graph.edges
    }


def test_sensitive_document_is_not_in_the_artifact():
    graph = parse_terraform_plan(PLAN, PlanConfiguration(STACK))

    for node_id in (f"{POLICY}secret", "boundary:iam_policy_inline:secret"):
        assert "policy_statements" not in node(graph, node_id).metadata
    assert "var.write" not in everything(graph)


def test_plan_alone_leaves_every_document_a_gap():
    graph = parse_terraform_plan(PLAN)

    assert related(graph) == []
    assert {resource for resource, _, _ in gaps(graph)} == {
        "aws_iam_policy.chosen",
        'aws_iam_policy.each["a"]',
        'aws_iam_policy.each["b"]',
        "aws_iam_policy.read",
        "aws_iam_policy.secret",
        "aws_iam_policy.text",
        "aws_iam_policy.write",
        "aws_iam_role.app",
        "aws_iam_role_policy.secret",
        "aws_opensearchserverless_access_policy.logs",
        "aws_opensearchserverless_security_policy.logs",
        "aws_s3_bucket_policy.ledger",
        'module.grant["x"].aws_iam_policy.this',
    }


# One document at a time.


def resource(address, values, **change):
    module, kind, name = re.fullmatch(
        r"(?:(.+)\.)?(aws_\w+)\.(\w+)(?:\[.*\])?", address
    ).groups("")
    return {
        "module": module,
        "address": address,
        "mode": "managed",
        "type": kind,
        "name": name,
        "values": values,
        "change": change,
    }


BUCKET = resource(
    "aws_s3_bucket.b",
    {"tags": {"t": "x"}},
    unknown={"arn": True, "tags": {"u": True}},
)
SECRET = resource(
    "aws_s3_bucket.s",
    {"bucket": "hidden"},
    unknown={"arn": True},
    sensitive={"bucket": True},
)
KNOWN = resource("aws_s3_bucket.k", {"bucket": "known"}, unknown={"arn": True})


def policy(address="aws_iam_policy.p"):
    return resource(address, {"name": "p"}, unknown={"policy": True})


def plan(
    tmp_path,
    files,
    *resources,
    variables=None,
    configuration=None,
    data=(),
    again=(),
    undeclared=(),
):
    """A graph of a plan, and of the files that it is said to be made from."""
    stack = tmp_path / "stack"
    declared = "".join(
        f'variable "{name}" {{}}\n'
        for name in variables or ()
        if name not in undeclared
    )
    if isinstance(files, str):
        files += declared
    elif declared:
        files = {**files, "variables.tf": declared}
    for name, text in ({"main.tf": files} if isinstance(files, str) else files).items():
        path = stack / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
    root = {"resources": [], "child_modules": []}
    modules = {"": root}
    changes = [{"address": address, "change": {}} for address in again]
    for item in resources or (BUCKET, SECRET, KNOWN, policy()):
        item = dict(item)
        module, change = item.pop("module"), item.pop("change")
        if module not in modules:
            modules[module] = {"address": module, "resources": []}
            root["child_modules"].append(modules[module])
        modules[module]["resources"].append(item)
        changes.append(
            {
                "address": item["address"],
                "change": {
                    "actions": ["create"],
                    "after_unknown": change.get("unknown", {}),
                    "after_sensitive": change.get("sensitive", {}),
                },
            }
        )
    path = tmp_path / "plan.json"
    path.write_text(
        json.dumps(
            {
                "format_version": "1.2",
                "variables": {
                    name: {"value": value} for name, value in (variables or {}).items()
                },
                "planned_values": {"root_module": root},
                "resource_changes": changes,
                "configuration": {"root_module": configuration or {}},
                "prior_state": {
                    "values": {
                        "root_module": {
                            "resources": [
                                {
                                    "address": address,
                                    "mode": "data",
                                    "values": values,
                                    "sensitive_values": marks,
                                }
                                for address, values, marks in data
                            ]
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    return parse_terraform_plan(path, PlanConfiguration(stack))


def written(resource='"${aws_s3_bucket.b.arn}/*"', action='"s3:GetObject"', more=""):
    return (
        'resource "aws_iam_policy" "p" {\n  name = "p"\n  policy = jsonencode({\n'
        f'    Statement = [{{ Effect = "Allow", Action = {action}, '
        f"Resource = {resource} }}]\n  }})\n}}\n{more}"
    )


def statements(graph, node_id=f"{POLICY}p"):
    return node(graph, node_id).metadata.get("policy_statements")


READS = [(f"{POLICY}p", "datastore:aws_s3_bucket:b", "reads")]


def test_document_of_a_new_bucket(tmp_path):
    graph = plan(tmp_path, written())

    assert related(graph) == READS
    assert gaps(graph) == []
    assert len(node(graph, f"{POLICY}p").metadata["policy_sha256"]) == 64


@pytest.mark.parametrize(
    "expression, value",
    [
        ("var.v", "text"),
        ("var.v", ["a", "b"]),
        ("var.v", True),
        ("var.v.k", {"k": "x"}),
        ('var.v["k"]', {"k": "x"}),
        ("var.v[1]", ["a", "b"]),
        ("local.l", "text"),
        ("local.nested.list[0]", "text"),
        ('"a-${var.v}-b"', "text"),
        ('"a-${var.v}-b"', 7),
        ('"a-${var.v}-b"', True),
    ],
)
def test_value_of_a_variable(tmp_path, expression, value):
    more = "locals {\n  l = var.v\n  nested = { list = [local.l] }\n}\n"
    graph = plan(
        tmp_path,
        written(more=more).replace('Effect = "Allow"', f"Sid = {expression}"),
        variables={"v": value},
    )
    expected = {
        "var.v": value,
        "var.v.k": "x",
        'var.v["k"]': "x",
        "var.v[1]": "b",
        "local.l": value,
        "local.nested.list[0]": value,
    }.get(expression, f"a-{str(value).lower() if value is True else value}-b")

    (statement,) = statements(graph)
    assert statement["Sid"] == expected
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "expression",
    [
        "var.missing",
        "var.v.missing",
        "var.v[9]",
        'var.v[0]["k"]',
        "local.missing",
        "local.circle",
        "local.twice",
        "each.value",
        "each.key",
        "count.index",
        "path.module",
        "terraform.workspace",
        "upper(var.v)",
        "provider::aws::arn_parse(var.v)",
        "[for item in var.v : item]",
        "data.aws_region.current.name",
        "aws_s3_bucket.other.arn",
        "aws_s3_bucket.b.missing",
        "aws_s3_bucket.b.tags",
        "aws_s3_bucket.b.tags.u",
        "module.other.out",
        "aws_s3_bucket.b",
        "aws_s3_bucket.b[var.v[0]].arn",
        '"a-${var.v}"',
        '"%{ if true }a%{ endif }"',
        '"a-${upper("}")}"',
    ],
)
def test_part_that_is_not_resolved_keeps_the_gap(tmp_path, expression):
    more = (
        "locals {\n  circle = local.round\n  round = local.circle\n  twice = 1\n}\n"
        "locals {\n  twice = 2\n}\n"
    )
    graph = plan(
        tmp_path,
        written(more=more).replace('Effect = "Allow"', f"Sid = {expression}"),
        variables={"v": ["a"]},
    )

    # The rest of the document is read.
    assert related(graph) == READS
    assert gaps(graph) == [("aws_iam_policy.p", UNAVAILABLE, IN_PART)]


@pytest.mark.parametrize(
    "document",
    [
        "var.document",
        'file("policy.json")',
        "local.document",
        "data.aws_iam_policy_document.other.json",
        "data.aws_iam_policy_document.merged.json",
        "data.aws_iam_policy_document.dynamic.json",
        '"text"',
        "aws_s3_bucket.b.arn",
        "[1]",
    ],
)
def test_document_that_the_files_do_not_show_is_a_gap(tmp_path, document):
    files = (
        f'resource "aws_iam_policy" "p" {{\n  name = "p"\n  policy = {document}\n}}\n'
        'data "aws_iam_policy_document" "merged" {\n'
        "  source_policy_documents = [var.document]\n}\n"
        'data "aws_iam_policy_document" "dynamic" {\n'
        '  dynamic "statement" {\n    for_each = [1]\n    content {}\n  }\n}\n'
    )
    graph = plan(tmp_path, files)

    assert related(graph) == []
    assert gaps(graph) == [("aws_iam_policy.p", UNAVAILABLE, UNKNOWN)]


@pytest.mark.parametrize(
    "files",
    [
        {"main.tf": "locals {}\n"},
        # An override file replaces the argument, and either could count.
        {"main.tf": written(), "main_override.tf": written('"*"')},
        {"main.tf": written(), "main.tofu": written('"*"')},
        {"main.tf": 'resource "aws_iam_policy" "p" {\n  name = "p"\n}\n'},
    ],
)
def test_resource_that_the_files_do_not_declare_once_is_a_gap(tmp_path, files):
    graph = plan(tmp_path, files)

    assert related(graph) == []
    assert gaps(graph) == [("aws_iam_policy.p", UNAVAILABLE, UNKNOWN)]


def test_escapes_of_the_json_syntax(tmp_path):
    text = '{"Statement": [{"Sid": "$${aws:username}%%{x}", "Effect": "Allow"}]}'
    body = {"resource": {"aws_iam_policy": {"p": {"name": "p", "policy": text}}}}
    graph = plan(tmp_path, {"main.tf.json": json.dumps(body)})

    assert statements(graph)[0]["Sid"] == "${aws:username}%{x}"
    assert gaps(graph) == []


def test_json_syntax(tmp_path):
    body = {
        "resource": {
            "aws_iam_policy": {
                "p": {
                    "name": "p",
                    "policy": '{"Statement": [{"Effect": "Allow", "Action": '
                    '"s3:GetObject", "Resource": "${aws_s3_bucket.b.arn}/*"}]}',
                }
            }
        }
    }
    graph = plan(tmp_path, {"main.tf.json": json.dumps(body)})

    assert related(graph) == READS
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "variable",
    [
        "aws:username",
        "aws:PrincipalTag/team, 'none'",
        "saml:sub",
        "*",
        "?",
        "$",
        "aws_s3_bucket.b.arn",
    ],
)
def test_policy_variable_is_text(tmp_path, variable):
    """What is escaped is no reference, whatever its form."""
    text = f'"${{aws_s3_bucket.b.arn}}/$${{{variable}}}/*"'
    graph = plan(
        tmp_path,
        written(text).replace('Effect = "Allow"', f'Sid = "$${{{variable}}}"'),
    )

    assert statements(graph)[0]["Sid"] == f"${{{variable}}}"
    assert statements(graph)[0]["Resource"] == (
        f"${{aws_s3_bucket.b.arn}}/${{{variable}}}/*"
    )
    assert related(graph) == READS
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "attribute, resource",
    [
        ("aws_s3_bucket.k.bucket", '"arn:aws:s3:::${aws_s3_bucket.k.bucket}/*"'),
        ("aws_s3_bucket.k.arn", "aws_s3_bucket.k.arn"),
    ],
)
def test_attribute_that_the_plan_knows_or_not(tmp_path, attribute, resource):
    graph = plan(tmp_path, written(resource))

    assert related(graph) == [(f"{POLICY}p", "datastore:aws_s3_bucket:k", "reads")]
    assert gaps(graph) == []
    assert ("known" in json.dumps(statements(graph))) == attribute.endswith("bucket")


# Nothing sensitive is read, whether the plan marks the document or not.


@pytest.mark.parametrize(
    "expression",
    ["var.v", "local.l", "aws_s3_bucket.s.bucket", "data.aws_x.s.text", "module.m.out"],
)
@pytest.mark.parametrize("inside", ["%s", '"a-${%s}"'])
def test_sensitive_value_leaves_the_whole_document_a_gap(tmp_path, expression, inside):
    more = "locals {\n  l = var.v\n}\n" + 'module "m" {\n  source = "./m"\n}\n'
    graph = plan(
        tmp_path,
        {
            "main.tf": written(more=more).replace(
                'Effect = "Allow"', f"Sid = {inside % expression}"
            ),
            "m/main.tf": 'output "out" {\n  value = "hidden"\n  sensitive = true\n}\n',
        },
        variables={"v": "hidden"},
        configuration={
            "variables": {"v": {"sensitive": True}},
            "module_calls": {
                "m": {"module": {"outputs": {"out": {"sensitive": True}}}}
            },
        },
        data=[("data.aws_x.s", {"text": "hidden"}, {"text": True})],
    )

    assert statements(graph) is None
    assert related(graph) == []
    assert gaps(graph) == [("aws_iam_policy.p", UNAVAILABLE, UNKNOWN)]
    assert "hidden" not in everything(graph)


@pytest.mark.parametrize("function", ["sensitive", "nonsensitive"])
def test_function_that_marks_a_value_leaves_the_whole_document_a_gap(
    tmp_path, function
):
    files = (
        'resource "aws_iam_policy" "p" {\n  name = "p"\n'
        "  policy = data.aws_iam_policy_document.d.json\n}\n"
        'data "aws_iam_policy_document" "d" {\n  statement {\n'
        f'    sid = {function}("hidden")\n    actions = ["s3:GetObject"]\n'
        "    resources = [aws_s3_bucket.b.arn]\n  }\n}\n"
    )
    graph = plan(tmp_path, files)

    assert statements(graph) is None
    assert gaps(graph) == [("aws_iam_policy.p", UNAVAILABLE, UNKNOWN)]


def test_document_that_the_plan_marks_as_sensitive_is_not_read(tmp_path):
    marked = resource(
        "aws_iam_policy.p",
        {"name": "p"},
        unknown={"policy": True},
        sensitive={"policy": True},
    )
    graph = plan(tmp_path, written(), BUCKET, marked)

    assert statements(graph) is None
    assert gaps(graph) == [("aws_iam_policy.p", UNAVAILABLE, UNKNOWN)]


# Data sources, modules and instances.


@pytest.mark.parametrize(
    "marks, value", [({}, "eu-west-1"), ({"name": True}, None), ({"tags": {}}, "x")]
)
def test_data_source_that_the_plan_read(tmp_path, marks, value):
    graph = plan(
        tmp_path,
        written().replace('Effect = "Allow"', "Sid = data.aws_region.r.name"),
        data=[("data.aws_region.r", {"name": value or "hidden"}, marks)],
    )

    assert (statements(graph) or [{}])[0].get("Sid") == value


def test_data_source_that_is_read_again_has_no_value(tmp_path):
    """The state still holds what it found the last time."""
    address = "data.aws_region.r"
    graph = plan(
        tmp_path,
        written().replace('Effect = "Allow"', f"Sid = {address}.name"),
        data=[(address, {"name": "old"}, {})],
        again=[address],
    )

    assert statements(graph)[0]["Sid"] == f"${{{address}.name}}"
    assert gaps(graph) == [("aws_iam_policy.p", UNAVAILABLE, IN_PART)]


def test_variable_that_the_files_do_not_declare_has_no_value(tmp_path):
    """Whether it is sensitive is then not known."""
    graph = plan(
        tmp_path,
        written().replace('Effect = "Allow"', "Sid = var.v"),
        variables={"v": "hidden"},
        undeclared=["v"],
    )

    assert "hidden" not in everything(graph)
    assert gaps(graph) == [("aws_iam_policy.p", UNAVAILABLE, IN_PART)]


MODULE = {
    "main.tf": 'module "m" {\n  source = "./m"\n  bucket = aws_s3_bucket.b.arn\n'
    "  stage = each.key\n}\n",
    "m/main.tf": 'variable "bucket" {}\nvariable "stage" {}\n'
    'variable "path" {\n  default = "file"\n}\n'
    + written('"${var.bucket}/${var.stage}/${var.path}/*"')
    + 'output "arn" {\n  value = aws_iam_policy.p.arn\n}\n',
}
CALLS = {
    "module_calls": {
        "m": {
            "module": {
                "variables": {"bucket": {}, "stage": {}, "path": {"default": "plan"}}
            }
        }
    }
}


def test_module_is_given_its_values_by_the_call(tmp_path):
    address = 'module.m["a.b"].aws_iam_policy.p'
    graph = plan(
        tmp_path, MODULE, BUCKET, policy(address), configuration=CALLS, variables={}
    )
    node_id = POLICY + address

    assert statements(graph, node_id)[0]["Resource"] == (
        "${aws_s3_bucket.b.arn}/a.b/plan/*"
    )
    assert related(graph) == [(node_id, "datastore:aws_s3_bucket:b", "reads")]
    assert gaps(graph) == []


def test_output_of_a_module(tmp_path):
    files = {
        "main.tf": 'module "m" {\n  source = "./m"\n}\n' + written("module.m.arn"),
        "m/main.tf": 'output "arn" {\n  value = aws_s3_bucket.own.arn\n}\n',
    }
    own = resource("module.m.aws_s3_bucket.own", {}, unknown={"arn": True})
    graph = plan(
        tmp_path,
        files,
        own,
        policy(),
        configuration={"module_calls": {"m": {"module": {"outputs": {"arn": {}}}}}},
    )

    assert related(graph) == [
        (
            f"{POLICY}p",
            "datastore:aws_s3_bucket:module.m.aws_s3_bucket.own",
            "reads",
        )
    ]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "key, index", [('["x"]', "each.key"), ("[2]", "count.index"), ('["x"]', '"x"')]
)
def test_each_instance_has_its_own_bucket(tmp_path, key, index):
    buckets = [
        resource(f"aws_s3_bucket.b{other}", {}, unknown={"arn": True})
        for other in ('["x"]', '["y"]', "[2]")
    ]
    graph = plan(
        tmp_path,
        written(f"aws_s3_bucket.b[{index}].arn"),
        *buckets,
        policy(f"aws_iam_policy.p{key}"),
    )

    assert related(graph) == [
        (
            f"{POLICY}aws_iam_policy.p{key}",
            f"datastore:aws_s3_bucket:aws_s3_bucket.b{key}",
            "reads",
        )
    ]
    assert gaps(graph) == []


HEREDOC = """resource "aws_iam_policy" "p" {
  name   = "p"
  policy = <<-EOT
    {"Statement": [{"Sid": "%s", "Effect": "Allow", "Action": "s3:GetObject",
      "Resource": "${aws_s3_bucket.b["x"].arn}/*"}]}
  EOT
}
"""


@pytest.mark.parametrize(
    "sid, expected",
    [("read", []), ('${upper("a")}', [("aws_iam_policy.p", UNAVAILABLE, IN_PART)])],
)
def test_quotes_of_a_reference_do_not_end_the_text_around_it(tmp_path, sid, expected):
    bucket = resource('aws_s3_bucket.b["x"]', {}, unknown={"arn": True})
    graph = plan(tmp_path, HEREDOC % sid, bucket, policy())

    (statement,) = statements(graph)
    assert statement["Sid"] == sid
    assert related(graph) == [
        (f"{POLICY}p", 'datastore:aws_s3_bucket:aws_s3_bucket.b["x"]', "reads")
    ]
    assert gaps(graph) == expected


def test_index_of_the_other_kind_names_no_instance(tmp_path):
    bucket = resource('aws_s3_bucket.b["x"]', {}, unknown={"arn": True})
    address = 'aws_iam_policy.p["x"]'
    graph = plan(
        tmp_path, written("aws_s3_bucket.b[count.index].arn"), bucket, policy(address)
    )

    assert related(graph) == []
    assert (address, UNAVAILABLE, IN_PART) in gaps(graph)


# The other documents.


def test_trust_policy(tmp_path):
    role = resource(
        "aws_iam_role.r", {"name": "r"}, unknown={"assume_role_policy": True}
    )
    text = (
        'resource "aws_iam_role" "r" {\n  name = "r"\n'
        "  assume_role_policy = jsonencode({ Statement = [{\n"
        '    Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = %s }\n'
        "  }] })\n}\n"
    )
    read = plan(tmp_path / "a", text % "aws_iam_role.other.arn", role, OTHER)
    in_part = plan(tmp_path / "b", text % "upper(var.v)", role, OTHER)

    assert statements(read, "identity:iam_role:r")[0]["Principal"] == {
        "AWS": "${aws_iam_role.other.arn}"
    }
    assert gaps(read) == []
    (edge,) = read.edges
    assert (edge.from_node, edge.to_node, edge.type.value, edge.reason) == (
        "identity:iam_role:other",
        "identity:iam_role:r",
        "assumes_identity",
        "IAM trust policy names the role",
    )
    assert [item.resource_name for item in edge.evidence] == ["aws_iam_role.r"]
    # Whom a role trusts can take a relationship away, so half is not enough.
    assert statements(in_part, "identity:iam_role:r") is None
    assert gaps(in_part) == [
        (
            "aws_iam_role.r",
            UNAVAILABLE,
            "Planned field assume_role_policy is unknown or sensitive",
        )
    ]


def test_trust_policy_that_names_a_user_relates_no_role(tmp_path):
    role = resource(
        "aws_iam_role.r", {"name": "r"}, unknown={"assume_role_policy": True}
    )
    text = (
        'resource "aws_iam_role" "r" {\n  name = "r"\n'
        "  assume_role_policy = jsonencode({ Statement = [{\n"
        '    Effect = "Allow", Action = "sts:AssumeRole"\n'
        "    Principal = { AWS = aws_iam_user.u.arn }\n  }] })\n}\n"
    )
    user = resource("aws_iam_user.u", {"name": "u"}, unknown={"arn": True})
    graph = plan(tmp_path, text, role, user)

    assert graph.edges == []
    assert [
        message for name, _, message in gaps(graph) if name == "aws_iam_role.r"
    ] == ["IAM policy document cannot be evaluated from the plan"]


OTHER = resource("aws_iam_role.other", {"name": "other"}, unknown={"arn": True})


def inline(*names):
    return resource(
        "aws_iam_role.r",
        {"name": "r", "inline_policy": [{"name": name} for name in names]},
        unknown={"inline_policy": [{"policy": True} for _ in names]},
    )


BLOCK = (
    '  inline_policy {\n    name = "%s"\n    policy = jsonencode({ Statement = [{\n'
    '      Effect = "Allow", Action = "%s", Resource = aws_s3_bucket.b.arn\n'
    "    }] })\n  }\n"
)
ROLE = 'resource "aws_iam_role" "r" {\n  name = "r"\n%s}\n'


def test_inline_blocks_are_told_apart_by_name(tmp_path):
    """The plan has them in an order of its own."""
    blocks = BLOCK % ("a", "s3:GetObject") + BLOCK % ("b", "s3:PutObject")
    graph = plan(tmp_path, ROLE % blocks, BUCKET, inline("b", "a"))

    assert related(graph) == [
        ("boundary:iam_policy_inline:r:a", "datastore:aws_s3_bucket:b", "reads"),
        ("boundary:iam_policy_inline:r:b", "datastore:aws_s3_bucket:b", "writes"),
    ]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "blocks",
    [
        BLOCK % ("other", "s3:GetObject"),
        BLOCK % ("a", "s3:GetObject") + BLOCK % ("a", "s3:PutObject"),
        '  dynamic "inline_policy" {\n    for_each = var.names\n    content {\n'
        '      name = "a"\n      policy = "{}"\n    }\n  }\n',
    ],
)
def test_inline_block_that_is_not_found_is_a_gap(tmp_path, blocks):
    graph = plan(tmp_path, ROLE % blocks, BUCKET, inline("a"))

    assert related(graph) == []
    assert gaps(graph) == [
        (
            "aws_iam_role.r",
            UNAVAILABLE,
            "Planned field inline_policy.policy is unknown or sensitive",
        )
    ]


def test_policy_of_a_domain(tmp_path):
    domain = resource(
        "aws_opensearch_domain.d",
        {"domain_name": "d", "vpc_options": []},
        unknown={"access_policies": True},
    )
    text = (
        'resource "aws_opensearch_domain" "d" {\n  domain_name = "d"\n'
        "  access_policies = jsonencode({ Statement = [{\n"
        '    Effect = "Allow", Action = "es:*", Principal = { AWS = %s }\n'
        "  }] })\n}\n"
    )
    message = IN_PART.replace("policy", "access_policies", 1)
    named = plan(tmp_path / "a", text % "aws_iam_role.other.arn", domain, OTHER)
    in_part = plan(tmp_path / "b", text % "upper(var.v)", domain, OTHER)
    beside = text.replace("Effect", "Sid = upper(var.v), Effect")
    aside = plan(tmp_path / "c", beside % "aws_iam_role.other.arn", domain, OTHER)

    assert [(edge.exposure.state.value, edge.admits.value) for edge in named.edges] == [
        ("public", "principals")
    ]
    assert gaps(named) == []
    assert [edge.exposure.state.value for edge in in_part.edges] == ["unknown"]
    assert ("aws_opensearch_domain.d", UNAVAILABLE, message) in gaps(in_part)
    assert [edge.admits.value for edge in aside.edges] == ["principals"]
    assert gaps(aside) == [("aws_opensearch_domain.d", UNAVAILABLE, message)]


def test_principal_in_a_module(tmp_path):
    files = {
        "main.tf": 'module "m" {\n  source = "./m"\n}\n',
        "m/main.tf": 'resource "aws_s3_bucket_policy" "p" {\n'
        '  bucket = "ledger"\n  policy = jsonencode({ Statement = [{\n'
        '    Effect = "Allow", Action = "s3:GetObject", Resource = "*"\n'
        "    Principal = { AWS = aws_iam_role.r.arn }\n  }] })\n}\n",
    }
    role = resource("module.m.aws_iam_role.r", {"name": "r"}, unknown={"arn": True})
    bucket = resource(
        "module.m.aws_s3_bucket_policy.p",
        {"bucket": "ledger"},
        unknown={"policy": True},
    )
    graph = plan(
        tmp_path,
        files,
        role,
        bucket,
        configuration={"module_calls": {"m": {"module": {}}}},
    )

    assert related(graph) == [
        (
            "identity:iam_role:module.m.aws_iam_role.r",
            "datastore:aws_s3_bucket:ledger",
            "reads",
        )
    ]
    assert gaps(graph) == []


# What the files can cost.


def test_locals_that_grow_without_end_are_a_gap(tmp_path):
    chain = "".join(
        f"  l{index} = [local.l{index + 1}, local.l{index + 1}]\n"
        for index in range(60)
    )
    more = f"locals {{\n{chain}  l60 = 1\n}}\n"
    graph = plan(
        tmp_path, written(more=more).replace('Effect = "Allow"', "Sid = local.l0")
    )

    assert gaps(graph) == [("aws_iam_policy.p", UNAVAILABLE, UNKNOWN)]


def test_text_that_grows_without_end_is_a_gap(tmp_path):
    chain = "".join(
        f'  l{index} = "${{local.l{index + 1}}}${{local.l{index + 1}}}"\n'
        for index in range(12)
    )
    more = f'locals {{\n{chain}  l12 = "{"x" * 5000}"\n}}\n'
    graph = plan(
        tmp_path, written(more=more).replace('Effect = "Allow"', "Sid = local.l0")
    )

    assert gaps(graph) == [("aws_iam_policy.p", UNAVAILABLE, UNKNOWN)]


@pytest.mark.parametrize("depth", [100, 480, 900, 5000])
def test_deep_document_does_not_end_the_scan(tmp_path, depth):
    deep = f'{{"Statement": {"[" * depth}{"]" * depth}}}'
    body = {"resource": {"aws_iam_policy": {"p": {"name": "p", "policy": deep}}}}
    graph = plan(tmp_path, {"main.tf.json": json.dumps(body)})

    assert related(graph) == []


@pytest.mark.parametrize(
    "more, item, value",
    [
        # Each use of a value is counted, and not only each reference.
        (f"locals {{\n  big = [{', '.join(['1'] * 3000)}]\n}}\n", "local.big", ""),
        ("", '"-${var.v}"', "x" * 3000),
    ],
)
def test_value_that_is_used_many_times_is_a_gap(tmp_path, more, item, value):
    uses = ", ".join([item] * 100)
    graph = plan(
        tmp_path,
        written(more=more).replace('Effect = "Allow"', f"Sid = [{uses}]"),
        variables={"v": value},
    )

    assert gaps(graph) == [("aws_iam_policy.p", UNAVAILABLE, UNKNOWN)]


def test_long_chain_of_locals_does_not_end_the_scan(tmp_path):
    chain = "".join(f"  l{index} = local.l{index + 1}\n" for index in range(3000))
    more = f"locals {{\n{chain}  l3000 = 1\n}}\n"
    graph = plan(
        tmp_path, written(more=more).replace('Effect = "Allow"', "Sid = local.l0")
    )

    assert [resource for resource, _, _ in gaps(graph)] in ([], ["aws_iam_policy.p"])
