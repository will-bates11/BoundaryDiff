"""AWS managed policies and the buckets and tables that they reach.

The document of an AWS managed policy is not in the scan. What the common
ones allow on S3 and DynamoDB is known by name, always on every bucket and
table, so such a policy is related like one that is written out.
"""

import json

import pytest

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.parsers.iam_policy import MANAGED_ACCESS, managed_policy_statements
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan

BUCKET = "datastore:aws_s3_bucket:ledger"
TABLE = "datastore:aws_dynamodb_table:orders"
BOTH = {"reads", "writes"}
READS = {"reads"}
REACH = {
    "AdministratorAccess": {BUCKET: BOTH, TABLE: BOTH},
    "PowerUserAccess": {BUCKET: BOTH, TABLE: BOTH},
    "ReadOnlyAccess": {BUCKET: READS, TABLE: READS},
    "AmazonS3FullAccess": {BUCKET: BOTH},
    "AmazonS3ReadOnlyAccess": {BUCKET: READS},
    "AWSBackupServiceRolePolicyForS3Backup": {BUCKET: BOTH},
    "AmazonDynamoDBFullAccess": {TABLE: BOTH},
    "AmazonDynamoDBFullAccess_v2": {TABLE: BOTH},
    "AmazonDynamoDBReadOnlyAccess": {TABLE: READS},
    "job-function/DatabaseAdministrator": {BUCKET: BOTH, TABLE: BOTH},
    "job-function/DataScientist": {BUCKET: BOTH, TABLE: BOTH},
    "service-role/AmazonEC2RoleforSSM": {BUCKET: BOTH},
    "service-role/AmazonElasticMapReduceforEC2Role": {BUCKET: BOTH, TABLE: BOTH},
}
DATA = """
resource "aws_s3_bucket" "ledger" {
  bucket = var.name
}
resource "aws_dynamodb_table" "orders" {
  name = "orders"
}
"""


def arn(name, partition="aws"):
    return f"arn:{partition}:iam::aws:policy/{name}"


def role(policy, label="app"):
    return (
        f'resource "aws_iam_role" "{label}" {{\n  name = "{label}"\n'
        f'  managed_policy_arns = ["{policy}"]\n}}\n'
    )


ATTACHED = """
resource "aws_iam_role" "app" {
  name = "app"
}
resource "aws_iam_role_policy_attachment" "grant" {
  role       = aws_iam_role.app.name
  policy_arn = %s
}
"""


def source(tmp_path, text, name="main.tf"):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    return parse_terraform_files(str(tmp_path))


def planned(kind, label, **values):
    return {
        "address": f"{kind}.{label}",
        "mode": "managed",
        "type": kind,
        "name": label,
        "values": values,
    }


STORES = [
    planned("aws_s3_bucket", "ledger", bucket="ledger"),
    planned("aws_dynamodb_table", "orders", name="orders"),
]


def plan(tmp_path, *resources):
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "plan.json"
    path.write_text(
        json.dumps(
            {
                "format_version": "1.2",
                "complete": True,
                "planned_values": {"root_module": {"resources": list(resources)}},
                "resource_changes": [
                    {"address": item["address"], "change": {"actions": ["create"]}}
                    for item in resources
                ],
            }
        ),
        encoding="utf-8",
    )
    return parse_terraform_plan(path)


def reach(graph, node="boundary:iam_policy:"):
    found = {}
    for edge in graph.edges:
        if edge.from_node.startswith(node) and edge.type.value in BOTH:
            found.setdefault(edge.to_node, set()).add(edge.type.value)
    return found


def test_every_known_policy_is_tested():
    assert set(REACH) == set(MANAGED_ACCESS)


@pytest.mark.parametrize("name", REACH)
def test_source_policy_is_related_to_what_it_reaches(tmp_path, name):
    graph = source(tmp_path, DATA + role(arn(name)))

    node = f"boundary:iam_policy:{name.rsplit('/')[-1]}"
    assert reach(graph, node) == REACH[name]
    assert graph.coverage.gaps == ()


@pytest.mark.parametrize("name", REACH)
def test_plan_policy_is_related_to_what_it_reaches(tmp_path, name):
    graph = plan(
        tmp_path,
        *STORES,
        planned("aws_iam_role", "app", name="app", managed_policy_arns=[arn(name)]),
    )

    assert reach(graph) == REACH[name]
    assert graph.coverage.gaps == ()


def test_relationship_is_that_of_a_written_policy(tmp_path):
    graph = source(tmp_path, DATA + ATTACHED % f'"{arn("AmazonS3ReadOnlyAccess")}"')

    (edge,) = [item for item in graph.edges if item.to_node == BUCKET]
    assert edge.from_node == "boundary:iam_policy:AmazonS3ReadOnlyAccess"
    assert edge.reason == "IAM policy allows reading"
    assert [(item.file, item.resource_name) for item in edge.evidence] == [
        ("main.tf", "grant")
    ]


def test_plan_attachment_is_the_evidence(tmp_path):
    graph = plan(
        tmp_path,
        *STORES,
        planned("aws_iam_role", "app", name="app"),
        planned(
            "aws_iam_role_policy_attachment",
            "grant",
            role="app",
            policy_arn=arn("AmazonS3ReadOnlyAccess"),
        ),
    )

    (edge,) = [item for item in graph.edges if item.to_node == BUCKET]
    assert [item.resource_name for item in edge.evidence] == [
        "aws_iam_role_policy_attachment.grant"
    ]


def test_first_attachment_is_the_evidence(tmp_path):
    managed = [arn("AmazonS3ReadOnlyAccess")]
    in_plan = plan(
        tmp_path / "plan",
        *STORES,
        planned("aws_iam_role", "a", name="a", managed_policy_arns=managed),
        planned("aws_iam_role", "b", name="b", managed_policy_arns=managed),
    )
    in_source = source(
        tmp_path / "source", DATA + role(managed[0], "a") + role(managed[0], "b")
    )

    for graph, name in ((in_plan, "aws_iam_role.a"), (in_source, "a")):
        (edge,) = [item for item in graph.edges if item.to_node == BUCKET]
        assert [item.resource_name for item in edge.evidence] == [name]


@pytest.mark.parametrize(
    "written",
    [
        arn("AmazonS3FullAccess", "aws-us-gov"),
        "arn:${data.aws_partition.current.partition}:iam::aws:policy/AmazonS3FullAccess",
    ],
)
def test_partition_does_not_matter(tmp_path, written):
    assert reach(source(tmp_path, DATA + role(written))) == {BUCKET: BOTH}


@pytest.mark.parametrize("argument", ["name", "arn"])
def test_policy_that_a_data_source_looks_up(tmp_path, argument):
    value = "AmazonS3FullAccess" if argument == "name" else arn("AmazonS3FullAccess")
    lookup = f'data "aws_iam_policy" "found" {{\n  {argument} = "{value}"\n}}\n'

    graph = source(tmp_path, DATA + lookup + ATTACHED % "data.aws_iam_policy.found.arn")

    assert reach(graph) == {BUCKET: BOTH}


@pytest.mark.parametrize(
    "value",
    [
        # A policy of the account that carries the name of a managed one.
        "arn:aws:iam::123456789012:policy/AmazonS3FullAccess",
        "AmazonS3FullAccess",
        # Another path, another case, or text around the name.
        arn("job-function/AmazonS3FullAccess"),
        arn("DataScientist"),
        arn("amazons3fullaccess"),
        arn("AmazonS3FullAccessV2"),
        arn("AmazonS3FullAccess") + " or another",
        arn("AmazonEC2FullAccess"),
        arn("ViewOnlyAccess"),
    ],
)
def test_other_policies_are_related_to_nothing(tmp_path, value):
    graph = source(tmp_path / "source", DATA + role(value))
    in_plan = plan(
        tmp_path / "plan",
        *STORES,
        planned("aws_iam_role", "app", name="app", managed_policy_arns=[value]),
    )

    assert reach(graph) == reach(in_plan) == {}
    assert graph.coverage.gaps == in_plan.coverage.gaps == ()


@pytest.mark.parametrize("value", [None, 1, [], {}])
def test_value_that_is_no_text_names_no_policy(value):
    assert managed_policy_statements(value) is None


def test_attachment_that_is_unresolved_relates_nothing(tmp_path):
    attached = ATTACHED % f'"{arn("AmazonS3FullAccess")}"'
    graph = source(
        tmp_path, DATA + attached.replace("aws_iam_role.app.name", "var.role")
    )

    assert reach(graph) == {}


def test_policy_that_the_directory_declares_keeps_its_own_statements(tmp_path):
    # The label of a declared policy can be the name of a managed one.
    declared = """
resource "aws_iam_policy" "AmazonS3FullAccess" {
  name   = "own"
  policy = jsonencode({ Statement = [
    { Effect = "Allow", Action = "dynamodb:GetItem", Resource = "*" }
  ] })
}
"""
    graph = source(tmp_path, DATA + declared + role(arn("AmazonS3FullAccess")))

    found = {(edge.from_node, edge.to_node) for edge in graph.edges}
    assert reach(graph) == {TABLE: READS, BUCKET: BOTH}
    assert ("boundary:iam_policy:customer:AmazonS3FullAccess", TABLE) in found
    assert ("boundary:iam_policy:AmazonS3FullAccess", TABLE) not in found


def test_policy_reaches_the_buckets_of_the_directory_that_attaches_it(tmp_path):
    (tmp_path / "storage").mkdir()
    (tmp_path / "storage" / "main.tf").write_text(DATA, encoding="utf-8")
    graph = source(tmp_path, role(arn("AdministratorAccess")), "iam/main.tf")

    assert reach(graph) == {}


def test_attaching_a_policy_that_reaches_a_datastore_is_a_high_finding(tmp_path):
    base = source(tmp_path / "a", DATA + 'resource "aws_iam_role" "app" {}\n')
    head = source(
        tmp_path / "b",
        DATA
        + 'resource "aws_iam_role" "app" {\n'
        + f'  managed_policy_arns = ["{arn("AmazonS3ReadOnlyAccess")}"]\n}}\n',
    )

    risk = assess_diff_risk(compute_diff(base, head), head)

    (found,) = [
        item
        for item in risk["findings"]
        if item["id"].startswith("identity:iam_role:app->")
    ]
    assert found["score"] == 7
    assert "sensitive_destination" in found["signals"]
