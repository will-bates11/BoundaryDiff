"""The policies on the datastores other than S3 buckets and DynamoDB tables.

A DSQL cluster, an S3 table bucket with its tables, and an S3 vector bucket
take a policy of their own. AWS refuses one that lets everyone in, so none is
public, and the principals that one names are related to the datastore.
"""

import json

import pytest

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_configuration import PlanConfiguration
from boundarydiff.parsers.terraform_plan import parse_terraform_plan

UNRESOLVED = "terraform.resource_policy_unresolved"
UNAVAILABLE = "terraform.plan_value_unavailable"
TARGET = "The datastore of this resource is not known"
ACCOUNT = "arn:aws:iam::210987654321:root"
WHO = "identity:aws_account:210987654321"
REGION = "us-east-1:123456789012"


class Case:
    def __init__(self, store, name, attribute, argument, literal, action, **more):
        self.store = store
        # The argument that names the datastore, or "" where AWS gives it.
        self.name = name
        # The attribute that the policy names it by, and the argument for it.
        self.attribute = attribute
        self.argument = argument
        self.literal = literal
        self.action = action
        self.document = more.get("document", "policy")
        self.extra = more.get("extra", {})


CASES = {
    "aws_dsql_cluster_policy": Case(
        "aws_dsql_cluster",
        "",
        "identifier",
        "identifier",
        "abc",
        "dsql:DbConnect",
    ),
    "aws_s3tables_table_bucket_policy": Case(
        "aws_s3tables_table_bucket",
        "name",
        "arn",
        "table_bucket_arn",
        f"arn:aws:s3tables:{REGION}:bucket/shop",
        "s3tables:*",
        document="resource_policy",
    ),
    "aws_s3tables_table_policy": Case(
        "aws_s3tables_table_bucket",
        "name",
        "arn",
        "table_bucket_arn",
        f"arn:aws:s3tables:{REGION}:bucket/shop",
        "s3tables:*",
        document="resource_policy",
        extra={"namespace": "sales", "name": "orders"},
    ),
    "aws_s3vectors_vector_bucket_policy": Case(
        "aws_s3vectors_vector_bucket",
        "vector_bucket_name",
        "vector_bucket_arn",
        "vector_bucket_arn",
        f"arn:aws:s3vectors:{REGION}:bucket/shop",
        "s3vectors:*",
    ),
}
KINDS = sorted(CASES)
BY_ARN = sorted(set(KINDS) - {"aws_dsql_cluster_policy"})


def document(kind, principal=None, action=None, **more):
    statement = {
        "Effect": "Allow",
        "Principal": {"AWS": ACCOUNT} if principal is None else principal,
        "Action": action or CASES[kind].action,
        "Resource": "*",
        **more,
    }
    return json.dumps({"Statement": [statement]})


def store(kind, name='"shop"', label="x"):
    case = CASES[kind]
    line = f"  {case.name} = {name}\n" if case.name else ""
    return f'resource "{case.store}" "{label}" {{\n{line}}}\n'


def policy(kind, target=None, text=None, label="p"):
    case = CASES[kind]
    target = target or f"{case.store}.x.{case.attribute}"
    extra = "".join(f'  {key} = "{value}"\n' for key, value in case.extra.items())
    return (
        f'resource "{kind}" "{label}" {{\n  {case.argument} = {target}\n{extra}'
        f"  {case.document} = jsonencode({text or document(kind)})\n}}\n"
    )


def source(tmp_path, text):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "main.tf").write_bytes(text.encode("utf-8"))
    return parse_terraform_files(str(tmp_path))


def related(graph):
    return sorted((e.from_node, e.to_node, e.type.value) for e in graph.edges)


def gaps(graph):
    return [(gap.code, gap.message) for gap in graph.coverage.gaps]


def both(kind, label="x", who=WHO):
    node_id = f"datastore:{CASES[kind].store}:{label}"
    return [(who, node_id, "reads"), (who, node_id, "writes")]


def test_reproduction(tmp_path):
    graph = source(
        tmp_path,
        """
resource "aws_dsql_cluster" "ledger" {}

resource "aws_dsql_cluster_policy" "ledger" {
  identifier = aws_dsql_cluster.ledger.identifier
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::210987654321:root" }
      Action    = "dsql:DbConnect"
      Resource  = "*"
    }]
  })
}
""",
    )

    assert related(graph) == both("aws_dsql_cluster_policy", "ledger")
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


@pytest.mark.parametrize("kind", KINDS)
def test_principal_of_a_policy(tmp_path, kind):
    graph = source(tmp_path, store(kind) + policy(kind))

    assert related(graph) == both(kind)
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0
    (node,) = [node for node in graph.nodes if node.id.startswith("datastore:")]
    # What the policy says is recorded, and no flags, which are of a role.
    assert set(node.metadata) == {"policy_sha256", "policy_statements"}


@pytest.mark.parametrize("kind", KINDS)
def test_role_that_a_policy_names(tmp_path, kind):
    role = 'resource "aws_iam_role" "app" {\n  assume_role_policy = "{}"\n}\n'
    text = document(kind, {"AWS": "${aws_iam_role.app.arn}"})
    graph = source(tmp_path, role + store(kind) + policy(kind, text=text))

    assert related(graph) == both(kind, who="identity:iam_role:app")


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("more", [{}, {"Condition": {"Bool": {"x": "true"}}}])
def test_policy_for_everyone_is_never_public(tmp_path, kind, more):
    # AWS refuses to write one.
    text = document(kind, "*", **more)
    graph = source(tmp_path, store(kind) + policy(kind, text=text))

    assert related(graph) == []
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", KINDS)
def test_action_of_another_service_relates_nothing(tmp_path, kind):
    text = document(kind, action="s3:GetObject")
    graph = source(tmp_path, store(kind) + policy(kind, text=text))

    assert related(graph) == []
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", BY_ARN)
@pytest.mark.parametrize("end", ["", "/table/abc"])
def test_datastore_that_a_policy_names_by_its_arn(tmp_path, kind, end):
    named = json.dumps(CASES[kind].literal + end)
    declared = source(tmp_path / "a", store(kind) + policy(kind, named))
    outside = source(tmp_path / "b", policy(kind, named))

    assert related(declared) == both(kind)
    assert related(outside) == both(kind, "shop")
    assert gaps(declared) == gaps(outside) == []


def test_cluster_that_a_policy_names_by_its_identifier(tmp_path):
    kind = "aws_dsql_cluster_policy"
    graph = source(tmp_path, policy(kind, '"abc"'))

    assert related(graph) == both(kind, "abc")


@pytest.mark.parametrize(
    "target",
    [
        "var.name",
        # The name alone, the ARN of another service, and one of no bucket.
        '"shop"',
        '"arn:aws:s3:::shop"',
        '"arn:aws:s3:us-east-1:123456789012:bucket/shop"',
        '"urn:aws:SERVICE:us-east-1:123456789012:bucket/shop"',
        '"arn:aws:SERVICE:us-east-1:123456789012:other/shop"',
        '"arn:aws:SERVICE:us-east-1:123456789012:bucket/"',
        '"arn:aws:SERVICE:us-east-1:123456789012:bucket/a*"',
        "aws_s3_bucket.other.arn",
    ],
)
@pytest.mark.parametrize("kind", BY_ARN)
def test_datastore_that_is_not_known(tmp_path, kind, target):
    target = target.replace("SERVICE", CASES[kind].literal.split(":")[2])
    other = 'resource "aws_s3_bucket" "other" {}\n'
    graph = source(tmp_path, other + store(kind) + policy(kind, target))

    assert related(graph) == []
    assert gaps(graph) == [(UNRESOLVED, TARGET)]


def test_table_policy_that_takes_the_bucket_from_the_table(tmp_path):
    kind = "aws_s3tables_table_policy"
    table = (
        'resource "aws_s3tables_table" "t" {\n  name = "orders"\n'
        "  table_bucket_arn = aws_s3tables_table_bucket.x.arn\n}\n"
    )
    known = source(
        tmp_path / "a",
        store(kind) + table + policy(kind, "aws_s3tables_table.t.table_bucket_arn"),
    )
    other = source(
        tmp_path / "b",
        store(kind) + table + policy(kind, "aws_s3tables_table.t.arn"),
    )
    circle = source(
        tmp_path / "c",
        store(kind)
        + table.replace("aws_s3tables_table_bucket.x.arn", "aws_s3tables_table.t.arn")
        + policy(kind, "aws_s3tables_table.t.table_bucket_arn"),
    )

    assert related(known) == both(kind)
    assert gaps(known) == []
    for graph in (other, circle):
        assert related(graph) == []
        assert gaps(graph) == [(UNRESOLVED, TARGET)]


def namespace(target="aws_s3tables_table_bucket.x.arn"):
    return (
        'resource "aws_s3tables_namespace" "n" {\n  namespace = "sales"\n'
        f"  table_bucket_arn = {target}\n}}\n"
    )


def test_table_policy_that_takes_the_bucket_through_a_namespace(tmp_path):
    kind = "aws_s3tables_table_policy"
    table = (
        'resource "aws_s3tables_table" "t" {\n  name = "orders"\n'
        "  table_bucket_arn = aws_s3tables_namespace.n.table_bucket_arn\n}\n"
    )
    named = policy(kind, "aws_s3tables_table.t.table_bucket_arn")
    known = source(tmp_path / "a", store(kind) + namespace() + table + named)
    circle = source(
        tmp_path / "b",
        store(kind)
        + namespace("aws_s3tables_table.t.table_bucket_arn")
        + table
        + named,
    )

    assert related(known) == both(kind)
    assert gaps(known) == []
    assert related(circle) == []
    assert gaps(circle) == [(UNRESOLVED, TARGET)]


@pytest.mark.parametrize("kind", KINDS)
def test_policy_that_is_not_written_out(tmp_path, kind):
    case = CASES[kind]
    text = policy(kind).replace(f"jsonencode({document(kind)})", "var.policy")
    assert "var.policy" in text
    graph = source(tmp_path, store(kind) + text)

    assert related(graph) == []
    assert gaps(graph) == [(UNRESOLVED, "Resource policy is not written out")]
    assert case.store


@pytest.mark.parametrize("kind", KINDS)
def test_policy_that_lets_another_account_in_is_a_finding(tmp_path, kind):
    base = source(tmp_path / "a", store(kind))
    head = source(tmp_path / "b", store(kind) + policy(kind))
    risk = assess_diff_risk(compute_diff(base, head), head)
    scores = {item["id"]: item["score"] for item in risk["findings"]}

    node_id = f"datastore:{CASES[kind].store}:x"
    assert scores[f"{WHO}->{node_id}:writes"] >= 6


# Plan mode.


def planned(kind, label, values, unknown=(), refs=None):
    return {
        "address": f"{kind}.{label}",
        "type": kind,
        "name": label,
        "values": values,
        "unknown": {key: True for key in unknown},
        "expressions": {
            **{key: {"constant_value": value} for key, value in values.items()},
            **{
                key: {"references": [value, value.rpartition(".")[0]]}
                for key, value in (refs or {}).items()
            },
        },
    }


def plan(tmp_path, *resources):
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "plan.json"
    kept = ("address", "type", "name", "values")
    path.write_text(
        json.dumps(
            {
                "format_version": "1.2",
                "complete": True,
                "planned_values": {
                    "root_module": {
                        "resources": [
                            {"mode": "managed", **{key: item[key] for key in kept}}
                            for item in resources
                        ]
                    }
                },
                "resource_changes": [
                    {
                        "address": item["address"],
                        "change": {
                            "actions": ["create"],
                            "after_unknown": item["unknown"],
                        },
                    }
                    for item in resources
                ],
                "configuration": {
                    "root_module": {
                        "resources": [
                            {
                                "address": f"{item['type']}.{item['name']}",
                                "expressions": item["expressions"],
                            }
                            for item in resources
                        ]
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    return parse_terraform_plan(path)


def planned_store(kind, **values):
    case = CASES[kind]
    named = {case.name: "shop"} if case.name else {}
    return planned(case.store, "x", {**named, **values}, ("arn", case.attribute))


def planned_policy(kind, target=None, ref=None):
    case = CASES[kind]
    values = {case.document: document(kind), **case.extra}
    if target:
        return planned(kind, "p", {**values, case.argument: target})
    ref = ref or f"{case.store}.x.{case.attribute}"
    return planned(kind, "p", values, (case.argument,), {case.argument: ref})


@pytest.mark.parametrize("kind", KINDS)
def test_plan_of_a_new_datastore_and_its_policy(tmp_path, kind):
    graph = plan(tmp_path, planned_policy(kind), planned_store(kind))

    assert related(graph) == both(kind)
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


@pytest.mark.parametrize("kind", KINDS)
def test_plan_of_a_policy_on_a_datastore_that_exists(tmp_path, kind):
    case = CASES[kind]
    exists = planned(
        case.store, "x", {case.name or "identifier": "shop" if case.name else "abc"}
    )
    declared = plan(tmp_path / "a", exists, planned_policy(kind, case.literal))
    outside = plan(tmp_path / "b", planned_policy(kind, case.literal))

    assert related(declared) == both(kind)
    assert related(outside) == both(kind, "shop" if case.name else "abc")
    assert gaps(declared) == gaps(outside) == []


@pytest.mark.parametrize("kind", KINDS)
def test_plan_of_a_policy_that_is_unknown(tmp_path, kind):
    case = CASES[kind]
    ref = f"{case.store}.x.{case.attribute}"
    item = planned(kind, "p", {}, (case.argument, case.document), {case.argument: ref})
    graph = plan(tmp_path, planned_store(kind), item)

    assert related(graph) == []
    assert gaps(graph) == [
        (UNAVAILABLE, f"Planned field {case.document} is unknown or sensitive")
    ]


@pytest.mark.parametrize("kind", KINDS)
def test_plan_of_a_policy_on_what_is_not_known(tmp_path, kind):
    case = CASES[kind]
    other = planned("aws_s3_bucket", "other", {}, ("arn", "identifier"))
    ref = f"aws_s3_bucket.other.{case.attribute}"
    graph = plan(tmp_path, other, planned_store(kind), planned_policy(kind, ref=ref))

    assert related(graph) == []
    assert gaps(graph) == [
        (UNAVAILABLE, f"Planned field {case.argument} is unknown or sensitive")
    ]


def planned_table(ref="aws_s3tables_table_bucket.x.arn"):
    return planned(
        "aws_s3tables_table",
        "t",
        {"name": "orders"},
        ("arn", "table_bucket_arn"),
        {"table_bucket_arn": ref},
    )


@pytest.mark.parametrize(
    "ref, through, known",
    [
        ("aws_s3tables_table.t.table_bucket_arn", {}, True),
        ("aws_s3tables_table.t.arn", {}, False),
        ("aws_s3tables_table.missing.table_bucket_arn", {}, False),
        (
            "aws_s3tables_table.t.table_bucket_arn",
            {"ref": "aws_s3tables_table.t.table_bucket_arn"},
            False,
        ),
    ],
)
def test_plan_of_a_table_policy_that_takes_the_bucket_from_the_table(
    tmp_path, ref, through, known
):
    kind = "aws_s3tables_table_policy"
    graph = plan(
        tmp_path,
        planned_policy(kind, ref=ref),
        planned_table(**through),
        planned_store(kind),
    )

    assert related(graph) == (both(kind) if known else [])
    assert [code for code, _ in gaps(graph)] == ([] if known else [UNAVAILABLE])


@pytest.mark.parametrize("kind", BY_ARN)
def test_plan_of_a_policy_on_an_arn_that_names_no_datastore(tmp_path, kind):
    graph = plan(tmp_path, planned_policy(kind, CASES[kind].literal + "*"))

    assert related(graph) == []
    assert gaps(graph) == [(UNRESOLVED, TARGET)]


@pytest.mark.parametrize("written", ["%s", "replace(%s, 1, 2)"])
def test_text_around_the_argument_that_a_reference_repeats(tmp_path, written):
    kind = "aws_s3tables_table_policy"
    plan(
        tmp_path,
        planned_policy(kind, ref="aws_s3tables_table.t.table_bucket_arn"),
        planned_table(),
        planned_store(kind),
    )
    bucket = written % "aws_s3tables_table_bucket.x.arn"
    (tmp_path / "main.tf").write_text(
        f'resource "{kind}" "p" {{\n'
        "  table_bucket_arn = aws_s3tables_table.t.table_bucket_arn\n}\n"
        f'resource "aws_s3tables_table" "t" {{\n  table_bucket_arn = {bucket}\n}}\n',
        encoding="utf-8",
    )
    graph = parse_terraform_plan(tmp_path / "plan.json", PlanConfiguration(tmp_path))

    assert related(graph) == (both(kind) if written == "%s" else [])


def test_plan_of_a_table_that_is_expanded_like_its_bucket(tmp_path):
    kind = "aws_s3tables_table_policy"

    def expanded(item, key):
        return {**item, "address": f'{item["address"]}["{key}"]'}

    bucket = planned("aws_s3tables_table_bucket", "x", {}, ("arn",))
    table = planned_table("aws_s3tables_table_bucket.x")
    table["expressions"]["table_bucket_arn"]["references"] = [
        "aws_s3tables_table_bucket.x",
        "each.key",
    ]
    graph = plan(
        tmp_path,
        expanded(bucket, "a"),
        expanded(bucket, "b"),
        expanded(table, "a"),
        planned_policy(kind, ref='aws_s3tables_table.t["a"].table_bucket_arn'),
    )

    assert related(graph) == both(kind, 'aws_s3tables_table_bucket.x["a"]')
    assert gaps(graph) == []


def test_plan_of_a_table_policy_that_takes_the_bucket_through_a_namespace(tmp_path):
    kind = "aws_s3tables_table_policy"

    def through(target):
        return planned(
            "aws_s3tables_namespace",
            "n",
            {"namespace": "sales"},
            ("table_bucket_arn",),
            {"table_bucket_arn": target},
        )

    items = (
        planned_policy(kind, ref="aws_s3tables_table.t.table_bucket_arn"),
        planned_table("aws_s3tables_namespace.n.table_bucket_arn"),
        planned_store(kind),
    )
    known = plan(tmp_path / "a", *items, through("aws_s3tables_table_bucket.x.arn"))
    circle = plan(
        tmp_path / "b", *items, through("aws_s3tables_table.t.table_bucket_arn")
    )

    assert related(known) == both(kind)
    assert gaps(known) == []
    assert related(circle) == []
    assert [code for code, _ in gaps(circle)] == [UNAVAILABLE]


# A bucket policy on a directory bucket.

HOT = 'resource "aws_s3_directory_bucket" "x" {\n  bucket = "hot--use1-az4--x-s3"\n}\n'
DIRECTORY = "datastore:aws_s3_directory_bucket"
SESSION = {
    "Effect": "Allow",
    "Principal": {"AWS": ACCOUNT},
    "Action": "s3express:CreateSession",
    "Resource": "*",
}


def bucket_policy(target, **changes):
    text = json.dumps({"Statement": [{**SESSION, **changes}]})
    return (
        f'resource "aws_s3_bucket_policy" "p" {{\n  bucket = {target}\n'
        f"  policy = jsonencode({text})\n}}\n"
    )


def access(node_id):
    return [(WHO, node_id, "reads"), (WHO, node_id, "writes")]


@pytest.mark.parametrize(
    "target",
    [
        "aws_s3_directory_bucket.x.bucket",
        "aws_s3_directory_bucket.x.id",
        '"hot--use1-az4--x-s3"',
    ],
)
def test_policy_of_a_directory_bucket(tmp_path, target):
    graph = source(tmp_path, HOT + bucket_policy(target))

    assert related(graph) == access(f"{DIRECTORY}:x")
    assert gaps(graph) == []


def test_policy_of_a_directory_bucket_by_the_same_expression(tmp_path):
    text = HOT.replace('"hot--use1-az4--x-s3"', "var.hot")
    graph = source(tmp_path, text + bucket_policy("var.hot"))

    assert related(graph) == access(f"{DIRECTORY}:x")


def test_policy_of_a_directory_bucket_outside_the_scan(tmp_path):
    name = "cold--use1-az4--x-s3"
    graph = source(tmp_path, HOT + bucket_policy(f'"{name}"'))

    assert related(graph) == access(f"{DIRECTORY}:{name}")
    assert gaps(graph) == []


def test_policy_of_a_directory_bucket_is_never_public(tmp_path):
    # Its public access is blocked, and the setting cannot be changed.
    policies = bucket_policy("aws_s3_directory_bucket.x.id", Principal="*")
    graph = source(tmp_path, HOT + policies)

    assert related(graph) == []
    assert gaps(graph) == []


def test_action_of_a_bucket_does_not_reach_a_directory_bucket(tmp_path):
    text = bucket_policy("aws_s3_directory_bucket.x.id", Action="s3:GetObject")
    graph = source(tmp_path, HOT + text)

    assert related(graph) == []


@pytest.mark.parametrize("kind", ["acl", "public_access_block"])
def test_what_a_directory_bucket_does_not_take(tmp_path, kind):
    text = (
        f'resource "aws_s3_bucket_{kind}" "p" {{\n'
        "  bucket = aws_s3_directory_bucket.x.id\n}\n"
    )
    graph = source(tmp_path, HOT + text)

    assert related(graph) == []
    assert gaps(graph) == [(UNRESOLVED, TARGET)]


def test_plan_of_the_policy_of_a_directory_bucket(tmp_path):
    kind, name = "aws_s3_directory_bucket", "hot--use1-az4--x-s3"
    values = {"policy": json.dumps({"Statement": [SESSION]})}
    new = planned(kind, "x", {}, ("bucket", "id"))
    exists = planned(kind, "x", {"bucket": name})
    refers = planned(
        "aws_s3_bucket_policy", "p", values, ("bucket",), {"bucket": f"{kind}.x.id"}
    )
    names = planned("aws_s3_bucket_policy", "p", {**values, "bucket": name})

    for index, items in enumerate(((new, refers), (exists, names))):
        graph = plan(tmp_path / str(index), *items)
        assert related(graph) == access(f"{DIRECTORY}:x")
        assert gaps(graph) == []
    outside = plan(tmp_path / "outside", names)
    assert related(outside) == access(f"{DIRECTORY}:{name}")


def test_bucket_whose_name_ends_like_that_of_a_directory_bucket(tmp_path):
    text = bucket_policy('"archive-x-s3"', Action="s3:GetObject")
    graph = source(tmp_path, text)

    assert related(graph) == [(WHO, "datastore:aws_s3_bucket:archive-x-s3", "reads")]


def test_acl_by_the_name_of_a_directory_bucket(tmp_path):
    text = (
        'resource "aws_s3_bucket_acl" "p" {\n'
        '  bucket = "hot--use1-az4--x-s3"\n  acl = "public-read"\n}\n'
    )
    graph = source(tmp_path, HOT + text)

    # AWS refuses it. The directory bucket is not shown as public for it.
    assert [edge.to_node for edge in graph.edges] == [
        "datastore:aws_s3_bucket:hot--use1-az4--x-s3"
    ]


@pytest.mark.parametrize("kind", BY_ARN)
def test_plan_of_datastores_of_two_types_with_one_name(tmp_path, kind):
    table = planned("aws_dynamodb_table", "orders", {"name": "shop"})
    graph = plan(tmp_path, table, planned_policy(kind, CASES[kind].literal))

    assert related(graph) == both(kind, "shop")
