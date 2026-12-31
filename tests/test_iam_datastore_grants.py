"""Buckets and tables, and the IAM statements that grant access to them.

An S3 bucket and a DynamoDB table are reached through IAM alone. Each is a
datastore node, and a policy whose Allow statement names one is related to
it: as reads, as writes, or as both, by the actions of the statement.
"""

import json
import os
import shutil
import textwrap
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import EdgeType, NodeType
from boundarydiff.parsers import iam_datastores
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan
from boundarydiff.parsers.terraform_types import PLAN_TYPES, SOURCE_TYPES

ROOT = Path(__file__).resolve().parents[1]

BUCKET = "datastore:aws_s3_bucket:ledger"
LOGS = "datastore:aws_s3_bucket:logs"
TABLE = "datastore:aws_dynamodb_table:orders"
POLICY = "boundary:iam_policy:data"
READING = "IAM policy allows reading"
WRITING = "IAM policy allows writing"
UNRESOLVED = "terraform.datastore_grant_unresolved"
NOT_WRITTEN = "IAM policy grant is unresolved: a Resource is not written out"
NOT_DECLARED = (
    "IAM policy grant is unresolved: a Resource refers to a bucket or table "
    "that is not declared"
)
NOT_AN_ARN = "IAM policy grant is unresolved: a Resource with a wildcard is not an ARN"
MAY_NAME_BUCKET = (
    "IAM policy grant is unresolved: a Resource with a wildcard may name a "
    "bucket whose name is not written out"
)
READS = [(BUCKET, "reads")]
WRITES = [(BUCKET, "writes")]
BOTH = [(BUCKET, "reads"), (BUCKET, "writes")]

LEDGER = """
resource "aws_s3_bucket" "ledger" {
  bucket = "ledger"
}
"""
LOGS_BUCKET = """
resource "aws_s3_bucket" "logs" {
  bucket = "logs-app"
}
"""
ORDERS = """
resource "aws_dynamodb_table" "orders" {
  name         = "orders"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }
}
"""
STORES = LEDGER + LOGS_BUCKET + ORDERS


def statement(resource, action='"s3:GetObject"', **elements):
    """One statement in the object syntax of jsonencode."""
    written = {"Effect": '"Allow"', "Action": action, "Resource": resource} | elements
    lines = "\n".join(
        f"      {name} = {value}" for name, value in written.items() if value
    )
    return f"    {{\n{lines}\n    }}"


def managed(*statements):
    body = ",\n".join(statements)
    return f"""
resource "aws_iam_policy" "data" {{
  name = "data"
  policy = jsonencode({{
    Version = "2012-10-17"
    Statement = [
{body}
    ]
  }})
}}
"""


def source(tmp_path, text, directory=""):
    target = tmp_path / directory
    target.mkdir(parents=True, exist_ok=True)
    (target / "main.tf").write_text(textwrap.dedent(text), encoding="utf-8")
    return parse_terraform_files(str(tmp_path))


def granted(tmp_path, resource, action='"s3:GetObject"', stores=STORES, **elements):
    return source(tmp_path, stores + managed(statement(resource, action, **elements)))


def grants(graph, policy=POLICY):
    return sorted(
        (edge.to_node, edge.type.value)
        for edge in graph.edges
        if edge.from_node == policy and edge.type in (EdgeType.READS, EdgeType.WRITES)
    )


def gaps(graph):
    return sorted((gap.resource, gap.code, gap.message) for gap in graph.coverage.gaps)


def node(graph, node_id):
    (found,) = [item for item in graph.nodes if item.id == node_id]
    return found


def ids(graph, prefix="datastore:"):
    return sorted(item.id for item in graph.nodes if item.id.startswith(prefix))


# The nodes.


def test_reproduction_relates_the_inline_policy_to_the_bucket(tmp_path):
    graph = source(
        tmp_path,
        """
        resource "aws_s3_bucket" "ledger" {
          bucket = "ledger"
        }

        resource "aws_iam_role" "app" {
          name = "app"
        }

        resource "aws_iam_role_policy" "read" {
          name = "read"
          role = aws_iam_role.app.id
          policy = jsonencode({
            Version = "2012-10-17"
            Statement = [{
              Effect   = "Allow"
              Action   = ["s3:GetObject"]
              Resource = "${aws_s3_bucket.ledger.arn}/*"
            }]
          })
        }
        """,
    )

    assert node(graph, BUCKET).type == NodeType.DATASTORE
    assert sorted(
        (edge.from_node, edge.to_node, edge.type.value, edge.reason)
        for edge in graph.edges
    ) == [
        ("boundary:iam_policy_inline:read", BUCKET, "reads", READING),
        (
            "identity:iam_role:app",
            "boundary:iam_policy_inline:read",
            "crosses_boundary",
            "IAM inline role policy",
        ),
    ]
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


def test_bucket_and_table_are_datastores_with_their_declaration(tmp_path):
    graph = source(tmp_path, STORES)

    assert ids(graph) == [TABLE, BUCKET, LOGS]
    for node_id, label in ((BUCKET, "ledger"), (LOGS, "logs"), (TABLE, "orders")):
        found = node(graph, node_id)
        assert (found.type, found.name) == (NodeType.DATASTORE, label)
        assert [item.resource_name for item in found.evidence] == [label]
    assert graph.edges == []
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


def test_bucket_and_table_are_read_in_a_source_scan_and_in_a_plan():
    assert {"aws_s3_bucket", "aws_dynamodb_table"} <= SOURCE_TYPES <= PLAN_TYPES


def test_datastore_outside_the_scan_root_carries_its_directory(tmp_path):
    graph = source(
        tmp_path,
        LEDGER + managed(statement("aws_s3_bucket.ledger.arn")),
        "envs/prod",
    )

    assert grants(graph, "boundary:iam_policy:envs/prod/data") == [
        ("datastore:aws_s3_bucket:envs/prod/ledger", "reads")
    ]


def test_relationship_carries_the_policy_as_its_evidence(tmp_path):
    graph = granted(tmp_path, "aws_s3_bucket.ledger.arn")

    (edge,) = [item for item in graph.edges if item.type == EdgeType.READS]
    assert [(item.file, item.resource_name) for item in edge.evidence] == [
        ("main.tf", "data")
    ]
    assert edge.reason == READING


# How a Resource names a bucket or a table.


@pytest.mark.parametrize(
    "resource",
    [
        "aws_s3_bucket.ledger.arn",
        '"${aws_s3_bucket.ledger.arn}"',
        '"${aws_s3_bucket.ledger.arn}/*"',
        '"${aws_s3_bucket.ledger.arn}/reports/2026/*"',
        "aws_s3_bucket.ledger[0].arn",
        '"arn:aws:s3:::${aws_s3_bucket.ledger.id}/*"',
        '"arn:aws:s3:::${aws_s3_bucket.ledger.bucket}"',
        '"arn:aws:s3:::ledger"',
        '"arn:aws:s3:::ledger/*"',
        '"arn:aws:s3:::ledger/reports/*"',
        '"${aws_s3_bucket.ledger.arn}/${var.prefix}/*"',
        '"arn:aws:s3:::ledger/${var.prefix}"',
        '"arn:aws-us-gov:s3:::ledger"',
        '"arn:${data.aws_partition.current.partition}:s3:::ledger/*"',
        '["arn:aws:s3:::ledger", "arn:aws:s3:::ledger/*"]',
        "local.ledger",
    ],
)
def test_resource_that_names_the_bucket_relates_the_policy_to_it(tmp_path, resource):
    stores = STORES + "\nlocals {\n  ledger = aws_s3_bucket.ledger.arn\n}\n"
    graph = granted(tmp_path, resource, stores=stores)

    assert grants(graph) == READS
    assert ids(graph) == [TABLE, BUCKET, LOGS]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "resource",
    [
        "aws_dynamodb_table.orders.arn",
        '"${aws_dynamodb_table.orders.arn}/index/*"',
        "aws_dynamodb_table.orders.stream_arn",
        '"arn:aws:dynamodb:us-east-1:123456789012:table/orders"',
        '"arn:aws:dynamodb:*:*:table/orders/stream/*"',
        '"arn:aws:dynamodb:${var.region}:${data.aws_caller_identity.current.account_id}:table/${aws_dynamodb_table.orders.name}"',
        '"arn:aws:dynamodb:us-east-1:123456789012:table/${aws_dynamodb_table.orders.id}/index/by-day"',
    ],
)
def test_resource_that_names_the_table_relates_the_policy_to_it(tmp_path, resource):
    graph = granted(tmp_path, resource, '"dynamodb:GetItem"')

    assert grants(graph) == [(TABLE, "reads")]
    assert ids(graph) == [TABLE, BUCKET, LOGS]
    assert gaps(graph) == []


def test_bucket_is_found_by_its_name_and_not_by_its_label(tmp_path):
    stores = 'resource "aws_s3_bucket" "main" {\n  bucket = "ledger"\n}\n'
    graph = granted(tmp_path, '"arn:aws:s3:::ledger/*"', stores=stores)

    assert grants(graph) == [("datastore:aws_s3_bucket:main", "reads")]
    assert ids(graph) == ["datastore:aws_s3_bucket:main"]


def test_two_declarations_of_one_name_are_both_related(tmp_path):
    stores = ORDERS + ORDERS.replace('"orders" {', '"replica" {')
    graph = granted(
        tmp_path,
        '"arn:aws:dynamodb:*:*:table/orders"',
        '"dynamodb:Query"',
        stores=stores,
    )

    assert grants(graph) == [
        (TABLE, "reads"),
        ("datastore:aws_dynamodb_table:replica", "reads"),
    ]


@pytest.mark.parametrize(
    "resource",
    [
        # An access point, which is named after the bucket here.
        '"arn:aws:s3:us-east-1:123456789012:accesspoint/ledger"',
        '"arn:aws:s3:us-east-1:123456789012:accesspoint/ledger/object/*"',
        # The ARN of a bucket has no region and no account.
        '"arn:aws:s3:us-east-1::ledger"',
        '"arn:aws:s3:us-east-1::ledger/*"',
        '"arn:aws:s3::123456789012:ledger"',
        '"arn:aws:s3::123456789012:ledger/*"',
    ],
)
def test_arn_of_s3_with_a_region_or_an_account_is_not_of_a_bucket(tmp_path, resource):
    graph = granted(tmp_path, resource, '"s3:*"')

    assert grants(graph) == []
    assert ids(graph) == [TABLE, BUCKET, LOGS]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "resource",
    [
        # Neither is the ARN of a bucket.
        '"ledger"',
        "aws_s3_bucket.ledger.id",
        '"arn:aws:s3:us-east-1:123456789012:accesspoint/ledger"',
        '"arn:aws:s3:us-east-1:123456789012:accesspoint/ledger/object/*"',
        '"arn:aws:sqs:us-east-1:123456789012:ledger"',
        '"arn:aws:dynamodb:us-east-1:123456789012:table/ledger"',
        '"arn:aws:s3:::other-ledger/*"',
    ],
)
def test_resource_that_names_no_declared_bucket_relates_nothing_to_it(
    tmp_path, resource
):
    graph = granted(tmp_path, resource, '"*"')

    assert BUCKET not in [target for target, _ in grants(graph)]
    assert gaps(graph) == []


# What the actions allow.


@pytest.mark.parametrize(
    "action, expected",
    [
        ('"s3:GetObject"', READS),
        ('"s3:GetObjectVersion"', READS),
        ('"s3:ListBucket"', READS),
        ('"s3:GetBucketPolicy"', READS),
        ('"s3:DescribeJob"', READS),
        ('"S3:GETOBJECT"', READS),
        ('"s3:Get*"', READS),
        ('"s3:List*"', READS),
        ('"s3:GetObject?"', READS),
        ('["s3:GetObject", "s3:ListBucket"]', READS),
        ('"s3:PutObject"', WRITES),
        ('"s3:DeleteObject"', WRITES),
        ('"s3:AbortMultipartUpload"', WRITES),
        ('"s3:PutBucketPolicy"', WRITES),
        ('"s3:RestoreObject"', WRITES),
        ('"s3:Put*"', WRITES),
        ('"s3:Delete*"', WRITES),
        ('"s3:*"', BOTH),
        ('"*"', BOTH),
        ('"s3:*Object"', BOTH),
        ('"s3:G*"', BOTH),
        ('"s3:?etObject"', BOTH),
        ('["s3:GetObject", "s3:PutObject"]', BOTH),
        ('"dynamodb:GetItem"', []),
        ('"ec2:*"', []),
        ('"s3express:GetObject"', []),
        ('"GetObject"', []),
        ("[]", []),
    ],
)
def test_actions_decide_whether_a_bucket_is_read_or_written(tmp_path, action, expected):
    graph = granted(tmp_path, '"arn:aws:s3:::ledger/*"', action)

    assert grants(graph) == expected
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "action, kinds",
    [
        ("GetItem", ["reads"]),
        ("BatchGetItem", ["reads"]),
        ("Query", ["reads"]),
        ("Scan", ["reads"]),
        ("ConditionCheckItem", ["reads"]),
        ("PartiQLSelect", ["reads"]),
        ("DescribeTable", ["reads"]),
        ("GetRecords", ["reads"]),
        ("ListTagsOfResource", ["reads"]),
        ("PutItem", ["writes"]),
        ("UpdateItem", ["writes"]),
        ("DeleteItem", ["writes"]),
        ("BatchWriteItem", ["writes"]),
        ("PartiQLUpdate", ["writes"]),
        ("PartiQLInsert", ["writes"]),
        ("DeleteTable", ["writes"]),
        ("RestoreTableFromBackup", ["writes"]),
        ("Batch*", ["reads", "writes"]),
        ("PartiQL*", ["reads", "writes"]),
        ("*Item", ["reads", "writes"]),
        ("*", ["reads", "writes"]),
    ],
)
def test_actions_decide_whether_a_table_is_read_or_written(tmp_path, action, kinds):
    graph = granted(tmp_path, "aws_dynamodb_table.orders.arn", f'"dynamodb:{action}"')

    assert grants(graph) == [(TABLE, kind) for kind in kinds]


@pytest.mark.parametrize(
    "excluded, expected",
    [
        ('["iam:*"]', BOTH),
        ('["s3:Put*"]', BOTH),
        ('["s3:GetObject", "dynamodb:*"]', BOTH),
        ('["s3:*"]', []),
        ('["S3:*"]', []),
        ('"*"', []),
    ],
)
def test_not_action_allows_all_that_it_does_not_leave_out_whole(
    tmp_path, excluded, expected
):
    graph = granted(tmp_path, '"arn:aws:s3:::ledger/*"', "", NotAction=excluded)

    assert grants(graph) == expected


def test_deny_statement_relates_nothing(tmp_path):
    graph = granted(tmp_path, "aws_s3_bucket.ledger.arn", '"s3:*"', Effect='"Deny"')

    assert grants(graph) == []
    assert gaps(graph) == []


def test_statement_with_a_condition_is_still_a_grant(tmp_path):
    graph = granted(
        tmp_path,
        "aws_s3_bucket.ledger.arn",
        Condition='{ Bool = { "aws:SecureTransport" = "true" } }',
    )

    assert grants(graph) == READS


def test_statements_of_one_document_add_up(tmp_path):
    graph = source(
        tmp_path,
        STORES
        + managed(
            statement('"arn:aws:s3:::ledger/*"', '"s3:GetObject"'),
            statement("aws_s3_bucket.ledger.arn", '"s3:PutObject"'),
            statement('"arn:aws:s3:::ledger"', '"s3:ListBucket"'),
            statement("aws_dynamodb_table.orders.arn", '"dynamodb:Query"'),
        ),
    )

    assert grants(graph) == [(TABLE, "reads"), *BOTH]
    assert len(graph.edges) == 3


# Wildcards.


@pytest.mark.parametrize(
    "resource, action, expected",
    [
        ('"*"', '"s3:GetObject"', [(BUCKET, "reads"), (LOGS, "reads")]),
        ('"*"', '"dynamodb:PutItem"', [(TABLE, "writes")]),
        (
            '"*"',
            '["s3:GetObject", "dynamodb:PutItem"]',
            [(TABLE, "writes"), (BUCKET, "reads"), (LOGS, "reads")],
        ),
        ('"arn:aws:s3:::*"', '"s3:GetObject"', [(BUCKET, "reads"), (LOGS, "reads")]),
        ('"arn:aws:s3:::*/*"', '"s3:GetObject"', [(BUCKET, "reads"), (LOGS, "reads")]),
        (
            '"arn:aws:s3:::*/private/*"',
            '"s3:GetObject"',
            [(BUCKET, "reads"), (LOGS, "reads")],
        ),
        ('"arn:aws:s3:::logs-*"', '"s3:GetObject"', [(LOGS, "reads")]),
        ('"arn:aws:s3:::logs-*/*"', '"s3:GetObject"', [(LOGS, "reads")]),
        ('"arn:aws:s3:::l?dger"', '"s3:GetObject"', READS),
        ('"arn:aws:s3:::led*/*"', '"s3:GetObject"', READS),
        ('"arn:*:s3:::ledger"', '"s3:GetObject"', READS),
        ('"arn:aws:s3:*:*:ledger"', '"s3:GetObject"', READS),
        ('"arn:aws:s3:::audit-*"', '"s3:GetObject"', []),
        ('"arn:aws:s3:::ledger?"', '"s3:GetObject"', []),
        ('"arn:aws:dynamodb:*:*:table/*"', '"dynamodb:Scan"', [(TABLE, "reads")]),
        ('"arn:aws:dynamodb:*:*:*"', '"dynamodb:Scan"', [(TABLE, "reads")]),
        ('"arn:aws:dynamodb:*:*:table/ord*"', '"dynamodb:Scan"', [(TABLE, "reads")]),
        ('"arn:aws:dynamodb:*:*:table/orders-*"', '"dynamodb:Scan"', []),
        ('"arn:aws:dynamodb:*:*:global-table/*"', '"dynamodb:Scan"', []),
        ('"arn:aws:s3:::*"', '"dynamodb:Scan"', []),
    ],
)
def test_wildcard_is_matched_against_every_declared_datastore(
    tmp_path, resource, action, expected
):
    graph = granted(tmp_path, resource, action)

    assert grants(graph) == expected
    assert ids(graph) == [TABLE, BUCKET, LOGS]
    assert gaps(graph) == []


def test_every_action_on_every_resource_reaches_each_datastore(tmp_path):
    graph = granted(tmp_path, '"*"', '"*"')

    assert grants(graph) == [
        (TABLE, "reads"),
        (TABLE, "writes"),
        (BUCKET, "reads"),
        (BUCKET, "writes"),
        (LOGS, "reads"),
        (LOGS, "writes"),
    ]
    assert node(graph, POLICY).metadata["privileges"] == ["all_actions"]


@pytest.mark.parametrize(
    "excluded, expected",
    [
        ('"arn:aws:s3:::logs-app/*"', [(BUCKET, "reads"), (LOGS, "reads")]),
        ('["arn:aws:s3:::ledger", "arn:aws:s3:::ledger/*"]', [(LOGS, "reads")]),
        # An ARN that ends at the slash covers no object of the bucket.
        (
            '["arn:aws:s3:::ledger", "arn:aws:s3:::ledger/"]',
            [(BUCKET, "reads"), (LOGS, "reads")],
        ),
        (
            '[aws_s3_bucket.ledger.arn, "${aws_s3_bucket.ledger.arn}/*"]',
            [(LOGS, "reads")],
        ),
        # A part of the bucket is left out, and the rest is allowed.
        (
            '["arn:aws:s3:::ledger", "arn:aws:s3:::ledger/public/*"]',
            [(BUCKET, "reads"), (LOGS, "reads")],
        ),
        # Which part is left out is not written, so it is not all of it.
        (
            '["arn:aws:s3:::ledger", "${aws_s3_bucket.ledger.arn}/${var.prefix}"]',
            [(BUCKET, "reads"), (LOGS, "reads")],
        ),
        ('"arn:aws:s3:::l*"', []),
        ('"*"', []),
    ],
)
def test_not_resource_allows_what_it_does_not_cover(tmp_path, excluded, expected):
    graph = granted(tmp_path, "", NotResource=excluded)

    assert grants(graph) == expected


def test_not_resource_that_is_not_written_out_is_a_gap(tmp_path):
    graph = granted(tmp_path, "", NotResource="var.kept")

    assert grants(graph) == []
    assert gaps(graph) == [("data", UNRESOLVED, NOT_WRITTEN)]


def test_wildcard_does_not_reach_a_bucket_whose_name_is_not_written(tmp_path):
    stores = 'resource "aws_s3_bucket" "main" {\n  bucket_prefix = "ledger-"\n}\n'
    by_name = granted(tmp_path / "a", '"arn:aws:s3:::ledger-*"', stores=stores)
    every = granted(tmp_path / "b", '"arn:aws:s3:::*"', stores=stores)
    referred = granted(tmp_path / "c", "aws_s3_bucket.main.arn", stores=stores)

    assert grants(by_name) == []
    assert gaps(by_name) == [("data", UNRESOLVED, MAY_NAME_BUCKET)]
    assert grants(every) == [("datastore:aws_s3_bucket:main", "reads")]
    assert grants(referred) == [("datastore:aws_s3_bucket:main", "reads")]
    assert gaps(every) == gaps(referred) == []


@pytest.mark.parametrize(
    "resource, action",
    [
        ('"arn:aws:dynamodb:*:*:table/ord*"', '"dynamodb:Scan"'),
        ('"arn:aws:dynamodb:*:*:table/?rders/index/*"', '"dynamodb:Scan"'),
        ('"arn:aws:dynamodb:*:*:table/ord?rs"', '"*"'),
    ],
)
def test_wildcard_beside_a_table_whose_name_is_not_written_is_a_gap(
    tmp_path, resource, action
):
    stores = LEDGER + ORDERS.replace('= "orders"', "= var.name")
    graph = granted(tmp_path, resource, action, stores=stores)

    assert grants(graph) == []
    assert gaps(graph) == [
        (
            "data",
            UNRESOLVED,
            "IAM policy grant is unresolved: a Resource with a wildcard may name "
            "a table whose name is not written out",
        )
    ]


@pytest.mark.parametrize(
    "resource, action",
    [
        # No table can carry such an ARN.
        ('"arn:aws:dynamodb:*:*:global-table/*"', '"dynamodb:Scan"'),
        ('"arn:aws:dynamodb:*:*:table"', '"dynamodb:Scan"'),
        # The wildcard is in the name of a bucket.
        ('"arn:aws:s3:::l*"', '"*"'),
        # The actions are of another service.
        ('"arn:aws:dynamodb:*:*:table/ord*"', '"s3:*"'),
        # A name without a wildcard is a table of its own.
        ('"arn:aws:dynamodb:*:*:table/audit/index/*"', '"dynamodb:Scan"'),
    ],
)
def test_resource_that_cannot_name_the_unwritten_table_is_no_gap(
    tmp_path, resource, action
):
    stores = LEDGER + ORDERS.replace('= "orders"', "= var.name")
    graph = granted(tmp_path, resource, action, stores=stores)

    assert TABLE not in [target for target, _ in grants(graph)]
    assert gaps(graph) == []


# A bucket or a table that the scan does not declare.


def test_bucket_outside_the_scan_is_a_datastore_by_its_name(tmp_path):
    graph = granted(tmp_path, '"arn:aws:s3:::archive/*"', '"s3:PutObject"')

    found = node(graph, "datastore:aws_s3_bucket:archive")
    assert (found.type, found.name, found.evidence) == (
        NodeType.DATASTORE,
        "archive",
        [],
    )
    assert grants(graph) == [("datastore:aws_s3_bucket:archive", "writes")]
    assert gaps(graph) == []


def test_table_outside_the_scan_is_a_datastore_by_its_name(tmp_path):
    graph = granted(
        tmp_path,
        '"arn:aws:dynamodb:${var.region}:111122223333:table/audit/index/*"',
        '"dynamodb:Query"',
    )

    assert node(graph, "datastore:aws_dynamodb_table:audit").evidence == []
    assert grants(graph) == [("datastore:aws_dynamodb_table:audit", "reads")]


def test_named_datastore_is_one_node_for_every_policy_of_the_scan(tmp_path):
    text = managed(statement('"arn:aws:s3:::archive/*"'))
    source(tmp_path, text, "a")
    graph = source(tmp_path, text, "b")

    assert ids(graph) == ["datastore:aws_s3_bucket:archive"]
    assert grants(graph, "boundary:iam_policy:a/data") == [
        ("datastore:aws_s3_bucket:archive", "reads")
    ]
    assert grants(graph, "boundary:iam_policy:b/data") == [
        ("datastore:aws_s3_bucket:archive", "reads")
    ]


def test_wildcard_does_not_reach_a_bucket_of_another_directory(tmp_path):
    source(tmp_path, LEDGER, "a")
    graph = source(
        tmp_path,
        managed(
            statement('"*"'), statement('"arn:aws:s3:::ledger/*"', '"s3:PutObject"')
        ),
        "b",
    )

    # The name is that of the one bucket, and the star reads nothing there.
    assert grants(graph, "boundary:iam_policy:b/data") == [
        ("datastore:aws_s3_bucket:a/ledger", "writes")
    ]
    assert ids(graph) == ["datastore:aws_s3_bucket:a/ledger"]


@pytest.mark.parametrize("name", ['"other"', "var.name"])
def test_bucket_of_the_scan_path_does_not_stand_for_a_name_stated_below_it(
    tmp_path, name
):
    # A bucket that the scan path declares has no directory in its ID, like
    # a bucket that a statement names. Its label is not its name.
    source(tmp_path, f'resource "aws_s3_bucket" "ledger" {{\n  bucket = {name}\n}}\n')

    graph = source(tmp_path, managed(statement('"arn:aws:s3:::ledger/*"')), "iam")

    assert grants(graph, "boundary:iam_policy:iam/data") == []
    assert ids(graph) == [BUCKET]
    assert gaps(graph) == [
        (
            "data",
            UNRESOLVED,
            "IAM policy grant is unresolved: the bucket ledger is not declared "
            "and shares its node ID with a declared resource",
        )
    ]


def test_bucket_of_the_scan_path_with_the_stated_name_is_the_one_named_below_it(
    tmp_path,
):
    source(tmp_path, LEDGER + ORDERS)

    graph = source(
        tmp_path,
        managed(
            statement('"arn:aws:s3:::ledger/*"'),
            statement('"arn:aws:dynamodb:*:*:table/orders"', '"dynamodb:PutItem"'),
        ),
        "iam",
    )

    assert grants(graph, "boundary:iam_policy:iam/data") == [
        (TABLE, "writes"),
        (BUCKET, "reads"),
    ]
    assert [item.file for item in node(graph, BUCKET).evidence] == ["main.tf"]
    assert gaps(graph) == []


def test_bucket_of_a_directory_does_not_reserve_a_name_for_another(tmp_path):
    source(
        tmp_path, 'resource "aws_s3_bucket" "ledger" {\n  bucket = "other"\n}\n', "a"
    )

    graph = source(tmp_path, managed(statement('"arn:aws:s3:::ledger/*"')), "b")

    assert grants(graph, "boundary:iam_policy:b/data") == [(BUCKET, "reads")]
    assert node(graph, BUCKET).evidence == []
    assert gaps(graph) == []


def test_bucket_whose_name_is_not_written_does_not_stand_for_a_named_one(tmp_path):
    stores = 'resource "aws_s3_bucket" "main" {\n  bucket = var.name\n}\n'
    graph = granted(tmp_path, '"arn:aws:s3:::ledger/*"', stores=stores)

    assert grants(graph) == [("datastore:aws_s3_bucket:ledger", "reads")]
    assert ids(graph) == [
        "datastore:aws_s3_bucket:ledger",
        "datastore:aws_s3_bucket:main",
    ]
    assert gaps(graph) == []


def test_reference_to_one_of_two_buckets_without_a_written_name_names_that_one(
    tmp_path,
):
    stores = (
        'resource "aws_s3_bucket" "first" {\n  bucket = var.first\n}\n'
        'resource "aws_s3_bucket" "second" {\n  bucket_prefix = "second-"\n}\n'
    )
    graph = granted(tmp_path, '"${aws_s3_bucket.first.arn}/*"', stores=stores)

    assert grants(graph) == [("datastore:aws_s3_bucket:first", "reads")]
    assert gaps(graph) == []


def test_name_that_a_local_holds_is_the_name_of_the_bucket(tmp_path):
    stores = (
        'locals {\n  name = "ledger-prod"\n}\n'
        'resource "aws_s3_bucket" "main" {\n  bucket = local.name\n}\n'
    )
    graph = granted(tmp_path, '"arn:aws:s3:::ledger-*"', stores=stores)

    assert grants(graph) == [("datastore:aws_s3_bucket:main", "reads")]
    assert gaps(graph) == []


def test_reference_to_a_bucket_does_not_name_a_table(tmp_path):
    graph = granted(
        tmp_path,
        '"arn:aws:dynamodb:*:*:${aws_s3_bucket.ledger.id}"',
        '"dynamodb:*"',
    )

    assert grants(graph) == []
    assert gaps(graph) == [("data", UNRESOLVED, NOT_WRITTEN)]


@pytest.mark.parametrize(
    "action", ['"s3:${var.verb}Object"', '"${var.service}:GetObject"', "var.actions"]
)
def test_action_that_is_not_written_out_relates_nothing(tmp_path, action):
    graph = granted(tmp_path, "aws_s3_bucket.ledger.arn", action)

    assert grants(graph) == []
    # The document is reported, as it is without a bucket.
    assert [code for _, code, _ in gaps(graph)] == ["terraform.iam_policy_unresolved"]


@pytest.mark.parametrize("name", ['"other"', "var.name"])
def test_name_that_is_the_label_of_another_bucket_does_not_resolve(tmp_path, name):
    stores = f'resource "aws_s3_bucket" "ledger" {{\n  bucket = {name}\n}}\n'
    graph = granted(tmp_path, '"arn:aws:s3:::ledger/*"', stores=stores)

    assert grants(graph) == []
    assert gaps(graph) == [
        (
            "data",
            UNRESOLVED,
            "IAM policy grant is unresolved: the bucket ledger is not declared "
            "and shares its node ID with a declared resource",
        )
    ]


def test_table_name_that_is_the_label_of_another_table_does_not_resolve(tmp_path):
    stores = ORDERS.replace('= "orders"', '= "orders-v2"')
    graph = granted(
        tmp_path,
        '"arn:aws:dynamodb:*:*:table/orders"',
        '"dynamodb:Scan"',
        stores=stores,
    )

    assert grants(graph) == []
    assert gaps(graph) == [
        (
            "data",
            UNRESOLVED,
            "IAM policy grant is unresolved: the table orders is not declared "
            "and shares its node ID with a declared resource",
        )
    ]


# A Resource that the source does not state.


@pytest.mark.parametrize(
    "resource, message",
    [
        ("var.bucket_arn", NOT_WRITTEN),
        ('"${var.bucket_arn}/*"', NOT_WRITTEN),
        ('"arn:aws:s3:::${var.name}/*"', NOT_WRITTEN),
        ('"arn:aws:s3:::${var.env}-ledger"', NOT_WRITTEN),
        ("module.storage.bucket_arn", NOT_WRITTEN),
        # Another resource of S3, whose ARN names a bucket.
        ("aws_s3_object.report.arn", NOT_WRITTEN),
        ("aws_s3_access_point.shared.arn", NOT_WRITTEN),
        # A value of another resource, which can hold anything.
        ("aws_ssm_parameter.bucket.value", NOT_WRITTEN),
        ('"${aws_ssm_parameter.bucket.value}/*"', NOT_WRITTEN),
        ('"arn:aws:s3:::${aws_ssm_parameter.bucket.value}/*"', NOT_WRITTEN),
        ("aws_s3_bucket.ledger.bucket_domain_name", NOT_WRITTEN),
        ("data.aws_s3_bucket.shared.arn", NOT_WRITTEN),
        ('format("%s/*", aws_s3_bucket.ledger.arn)', NOT_WRITTEN),
        ('"arn:aws:s3:::prefix-${aws_s3_bucket.ledger.id}"', NOT_WRITTEN),
        ('"arn:aws:s3:::${aws_s3_bucket.ledger.id}-suffix/*"', NOT_WRITTEN),
        ('"arn:aws:${var.service}:::ledger"', NOT_WRITTEN),
        ("aws_s3_bucket.missing.arn", NOT_DECLARED),
        ('"${aws_s3_bucket.missing.arn}/*"', NOT_DECLARED),
        ('"arn:aws:s3:::${aws_s3_bucket.missing.id}/*"', NOT_DECLARED),
        ('"arn:aws:s3*"', NOT_AN_ARN),
        ('"arn:*"', NOT_AN_ARN),
        ('"*ledger*"', NOT_AN_ARN),
        ('"ledger?"', NOT_AN_ARN),
        # A variable that holds an object, and a looked-up table.
        ("var.bucket.arn", NOT_WRITTEN),
        ("data.aws_dynamodb_table.orders.stream_arn", NOT_WRITTEN),
    ],
)
def test_resource_that_cannot_be_matched_is_a_gap(tmp_path, resource, message):
    graph = granted(tmp_path, resource)

    assert grants(graph) == []
    assert ids(graph) == [TABLE, BUCKET, LOGS]
    assert gaps(graph) == [("data", UNRESOLVED, message)]


@pytest.mark.parametrize(
    "resource, message",
    [
        ('"arn:aws:dynamodb:us-east-1:123456789012:table/${var.table}"', NOT_WRITTEN),
        (
            '"arn:aws:dynamodb:us-east-1:123456789012:table/${var.table}/index/*"',
            NOT_WRITTEN,
        ),
        (
            '"arn:aws:dynamodb:us-east-1:123456789012:table/'
            '${aws_dynamodb_table.missing.name}"',
            NOT_DECLARED,
        ),
        # The replica of a table has the name of the table.
        ("aws_dynamodb_table_replica.orders.arn", NOT_WRITTEN),
    ],
)
def test_table_that_cannot_be_matched_is_a_gap(tmp_path, resource, message):
    graph = granted(tmp_path, resource, '"dynamodb:GetItem"')

    assert grants(graph) == []
    assert ids(graph) == [TABLE, BUCKET, LOGS]
    assert gaps(graph) == [("data", UNRESOLVED, message)]


def test_gap_is_recorded_once_for_a_policy_and_a_cause(tmp_path):
    graph = source(
        tmp_path,
        managed(
            statement('[var.one, "${var.two}/*"]'),
            statement("var.three", '"dynamodb:Scan"'),
            statement("aws_s3_bucket.missing.arn"),
        ),
    )

    assert gaps(graph) == [
        ("data", UNRESOLVED, NOT_WRITTEN),
        ("data", UNRESOLVED, NOT_DECLARED),
    ]


def test_resolved_resource_beside_an_unresolved_one_is_still_related(tmp_path):
    graph = granted(tmp_path, "[aws_s3_bucket.ledger.arn, var.other]")

    assert grants(graph) == READS
    assert gaps(graph) == [("data", UNRESOLVED, NOT_WRITTEN)]


@pytest.mark.parametrize(
    "resource, action",
    [
        # The actions are of another service.
        ("var.key_arn", '"kms:Decrypt"'),
        ("var.queue_arn", '["sqs:SendMessage", "sqs:ReceiveMessage"]'),
        ('"arn:aws:s3*"', '"ec2:Describe*"'),
        # The Resource is another resource of the configuration.
        ("aws_kms_key.ledger.arn", '"*"'),
        ('"${aws_sqs_queue.jobs.arn}"', '"*"'),
        ('"${aws_lambda_function.fn.arn}:*"', '"*"'),
        ("aws_lambda_function.fn.invoke_arn", '"*"'),
        ('"${aws_sns_topic.events.arn}"', '["s3:*", "sns:Publish"]'),
        # The ARN is of another service.
        ('"arn:aws:kms:${var.region}:${var.account}:key/${var.key}"', '"*"'),
        ('"arn:aws:logs:*:*:log-group:/aws/lambda/${var.name}:*"', '"*"'),
    ],
)
def test_resource_that_cannot_be_a_bucket_or_a_table_is_no_gap(
    tmp_path, resource, action
):
    graph = granted(tmp_path, resource, action)

    assert grants(graph) == []
    assert gaps(graph) == []


def test_deny_statement_that_is_not_written_out_is_no_gap(tmp_path):
    graph = granted(tmp_path, "var.bucket_arn", Effect='"Deny"')

    assert gaps(graph) == []


# The cost of matching.

TOO_MANY = (
    "IAM policy grant is unresolved: the statements are too many to match "
    "against the buckets and tables"
)


def buckets(count):
    return "".join(
        f'resource "aws_s3_bucket" "b{index}" {{\n  bucket = "bucket-{index}"\n}}\n'
        for index in range(count)
    )


def starred(count):
    """Resources that each cost the product of their length and a name's."""
    return ", ".join(f'"arn:aws:s3:::*{"a*" * 40}{index}"' for index in range(count))


def test_matching_ends_at_its_limit_with_a_gap(tmp_path, monkeypatch):
    # Source files are untrusted input, and a pattern of many stars costs
    # the product of its length and that of every name it is compared with.
    monkeypatch.setattr(iam_datastores, "MAX_MATCH_STEPS", 2_000)

    graph = granted(tmp_path, f"[{starred(40)}]", stores=buckets(40))

    assert grants(graph) == []
    assert gaps(graph) == [("data", UNRESOLVED, TOO_MANY)]


def test_limit_is_shared_by_the_documents_of_a_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(iam_datastores, "MAX_MATCH_STEPS", 2_000)
    second = managed(statement('"arn:aws:s3:::bucket-*"')).replace('"data"', '"later"')

    graph = source(
        tmp_path, buckets(40) + managed(statement(f"[{starred(40)}]")) + second
    )

    # The second document is small, and what is left does not cover it.
    assert grants(graph, "boundary:iam_policy:later") == []
    assert gaps(graph) == [
        ("data", UNRESOLVED, TOO_MANY),
        ("later", UNRESOLVED, TOO_MANY),
    ]


def test_limit_is_the_number_of_characters_that_matching_may_examine(monkeypatch):
    monkeypatch.setattr(iam_datastores, "MAX_MATCH_STEPS", 3)
    declared = iam_datastores.Declarations([])

    declared.spend(3)

    with pytest.raises(iam_datastores._TooMany):
        declared.spend(1)


def test_limit_is_the_documented_one():
    assert iam_datastores.MAX_MATCH_STEPS == 20_000_000
    for name in ("README.md", "docs/formats.md"):
        assert "20 million characters" in " ".join(
            (ROOT / name).read_text(encoding="utf-8").split()
        )


def test_each_directory_has_its_own_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(iam_datastores, "MAX_MATCH_STEPS", 2_000)
    source(tmp_path, buckets(40) + managed(statement(f"[{starred(40)}]")), "a")

    graph = source(
        tmp_path, buckets(2) + managed(statement('"arn:aws:s3:::bucket-*"')), "b"
    )

    assert grants(graph, "boundary:iam_policy:b/data") == [
        ("datastore:aws_s3_bucket:b/b0", "reads"),
        ("datastore:aws_s3_bucket:b/b1", "reads"),
    ]
    assert gaps(graph) == [("data", UNRESOLVED, TOO_MANY)]


def test_names_and_references_are_looked_up_and_not_compared(tmp_path, monkeypatch):
    # Comparing each of these with every bucket would cost many times the
    # limit that is set here.
    monkeypatch.setattr(iam_datastores, "MAX_MATCH_STEPS", 5_000)
    count = 60
    named = [f'"arn:aws:s3:::bucket-{index}/*"' for index in range(0, count, 2)]
    referred = [f"aws_s3_bucket.b{index}.arn" for index in range(1, count, 2)]

    graph = granted(tmp_path, f"[{', '.join(named + referred)}]", stores=buckets(count))

    assert grants(graph) == sorted(
        (f"datastore:aws_s3_bucket:b{index}", "reads") for index in range(count)
    )
    assert gaps(graph) == []


def test_limit_leaves_room_for_wildcards_in_a_large_directory(tmp_path):
    patterns = ", ".join(f'"arn:aws:s3:::bucket-{index}*"' for index in range(50))

    graph = granted(tmp_path, f"[{patterns}]", stores=buckets(200))

    assert len(grants(graph)) == 200
    assert gaps(graph) == []


def test_plan_matching_ends_at_its_limit_with_a_gap(tmp_path, monkeypatch):
    monkeypatch.setattr(iam_datastores, "MAX_MATCH_STEPS", 2_000)
    planned_buckets = [bucket(f"b{index}", f"bucket-{index}") for index in range(40)]
    patterns = [f"arn:aws:s3:::*{'a*' * 40}{index}" for index in range(40)]

    graph = plan(tmp_path, *planned_buckets, planned_policy(patterns))

    assert grants(graph) == []
    assert gaps(graph) == [("aws_iam_policy.data", UNRESOLVED, TOO_MANY)]


def test_limit_is_shared_by_the_documents_of_a_plan(tmp_path, monkeypatch):
    monkeypatch.setattr(iam_datastores, "MAX_MATCH_STEPS", 2_000)
    planned_buckets = [bucket(f"b{index}", f"bucket-{index}") for index in range(40)]
    patterns = [f"arn:aws:s3:::*{'a*' * 40}{index}" for index in range(40)]
    later = planned(
        "aws_iam_policy",
        "later",
        {"name": "later", "policy": document("arn:aws:s3:::bucket-*")},
    )

    graph = plan(tmp_path, *planned_buckets, planned_policy(patterns), later)

    assert grants(graph, "boundary:iam_policy:later") == []
    assert gaps(graph) == [
        ("aws_iam_policy.data", UNRESOLVED, TOO_MANY),
        ("aws_iam_policy.later", UNRESOLVED, TOO_MANY),
    ]


# The documents that are read.


def test_inline_block_of_a_role_is_related(tmp_path):
    graph = source(
        tmp_path,
        LEDGER + """
        resource "aws_iam_role" "app" {
          name = "app"

          inline_policy {
            name = "read"
            policy = jsonencode({
              Statement = [{
                Effect   = "Allow"
                Action   = "s3:GetObject"
                Resource = "${aws_s3_bucket.ledger.arn}/*"
              }]
            })
          }
        }
        """,
    )

    assert grants(graph, "boundary:iam_policy_inline:app:read") == READS
    (edge,) = [item for item in graph.edges if item.type == EdgeType.READS]
    assert [item.resource_name for item in edge.evidence] == ["app"]


def test_document_of_a_data_source_is_related(tmp_path):
    graph = source(
        tmp_path,
        STORES + """
        data "aws_iam_policy_document" "data" {
          statement {
            actions   = ["s3:GetObject", "s3:PutObject"]
            resources = ["${aws_s3_bucket.ledger.arn}/*"]
          }

          statement {
            effect        = "Allow"
            not_actions   = ["iam:*"]
            not_resources = [aws_s3_bucket.ledger.arn]
          }

          statement {
            effect    = "Deny"
            actions   = ["dynamodb:*"]
            resources = [aws_dynamodb_table.orders.arn]
          }
        }

        resource "aws_iam_policy" "data" {
          name   = "data"
          policy = data.aws_iam_policy_document.data.json
        }
        """,
    )

    assert grants(graph) == [
        (TABLE, "reads"),
        (TABLE, "writes"),
        *BOTH,
        (LOGS, "reads"),
        (LOGS, "writes"),
    ]


def test_document_in_a_heredoc_is_related(tmp_path):
    graph = source(
        tmp_path,
        LEDGER + """
        resource "aws_iam_policy" "data" {
          name   = "data"
          policy = <<-EOT
            {
              "Version": "2012-10-17",
              "Statement": {
                "Effect": "Allow",
                "Action": "s3:DeleteObject",
                "Resource": "${aws_s3_bucket.ledger.arn}/*"
              }
            }
          EOT
        }
        """,
    )

    assert grants(graph) == WRITES


def test_trust_policy_of_a_role_grants_nothing_on_a_datastore(tmp_path):
    graph = source(
        tmp_path,
        LEDGER + """
        resource "aws_iam_role" "app" {
          name = "app"
          assume_role_policy = jsonencode({
            Statement = [{
              Effect    = "Allow"
              Action    = "*"
              Resource  = "*"
              Principal = { Service = "lambda.amazonaws.com" }
            }]
          })
        }
        """,
    )

    assert graph.edges == []
    assert gaps(graph) == []


def test_inline_policy_of_an_unresolved_role_relates_nothing(tmp_path):
    graph = source(
        tmp_path,
        LEDGER + """
        resource "aws_iam_role_policy" "read" {
          role = var.role
          policy = jsonencode({
            Statement = [{
              Effect   = "Allow"
              Action   = "s3:GetObject"
              Resource = [aws_s3_bucket.ledger.arn, var.other]
            }]
          })
        }
        """,
    )

    assert graph.edges == []
    assert [code for _, code, _ in gaps(graph)] == [
        "terraform.iam_inline_role_unresolved"
    ]


def test_document_that_is_not_written_out_relates_nothing(tmp_path):
    graph = source(
        tmp_path,
        LEDGER
        + 'resource "aws_iam_policy" "data" {\n  name = "data"\n  policy = var.document\n}\n',
    )

    assert grants(graph) == []
    assert [code for _, code, _ in gaps(graph)] == ["terraform.iam_policy_unresolved"]


@pytest.mark.parametrize(
    "statements",
    [
        '"Allow"',
        '["Allow", 7]',
        '[{ Effect = "Allow", Action = 7, Resource = [7, { a = 1 }] }]',
        '[{ Effect = "Allow", Action = ["s3:GetObject", 7], Resource = 7 }]',
        '[{ Effect = "Allow", Action = { a = "s3:*" }, Resource = "*" }]',
    ],
)
def test_statement_of_another_shape_relates_nothing(tmp_path, statements):
    graph = source(
        tmp_path,
        LEDGER + f"""
resource "aws_iam_policy" "data" {{
  name   = "data"
  policy = jsonencode({{ Statement = {statements} }})
}}
""",
    )

    assert grants(graph) == []


# A plan.


def planned(kind, name, values, unknown=None, sensitive=None, module=""):
    return {
        "address": f"{module}{kind}.{name}",
        "kind": kind,
        "name": name,
        "values": values,
        "unknown": unknown or {},
        "sensitive": sensitive or {},
        "module": module.rstrip("."),
    }


def plan(tmp_path, *resources):
    root = {"resources": [], "child_modules": []}
    for resource in resources:
        module = root
        if resource["module"]:
            for child in root["child_modules"]:
                if child["address"] == resource["module"]:
                    module = child
                    break
            else:
                module = {"address": resource["module"], "resources": []}
                root["child_modules"].append(module)
        module["resources"].append(
            {
                "address": resource["address"],
                "mode": "managed",
                "type": resource["kind"],
                "name": resource["name"],
                "values": resource["values"],
            }
        )
    document = {
        "format_version": "1.2",
        "planned_values": {"root_module": root},
        "resource_changes": [
            {
                "address": resource["address"],
                "change": {
                    "after_unknown": resource["unknown"],
                    "after_sensitive": resource["sensitive"],
                },
            }
            for resource in resources
        ],
    }
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return parse_terraform_plan(path)


def bucket(name="ledger", bucket_name="ledger", **options):
    values = {"bucket": bucket_name, "arn": f"arn:aws:s3:::{bucket_name}"}
    return planned("aws_s3_bucket", name, values, **options)


def table(name="orders", table_name="orders", **options):
    values = {
        "name": table_name,
        "arn": f"arn:aws:dynamodb:us-east-1:123456789012:table/{table_name}",
    }
    return planned("aws_dynamodb_table", name, values, **options)


def document(resource, action="s3:GetObject", **elements):
    written = {"Effect": "Allow", "Action": action, "Resource": resource} | elements
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{k: v for k, v in written.items() if v}],
        }
    )


def planned_policy(resource, action="s3:GetObject", **elements):
    values = {"name": "data", "policy": document(resource, action, **elements)}
    return planned("aws_iam_policy", "data", values)


def test_plan_relates_a_policy_to_the_bucket_and_the_table_it_names(tmp_path):
    graph = plan(
        tmp_path,
        bucket(),
        table(),
        planned_policy(
            [
                "arn:aws:s3:::ledger/*",
                "arn:aws:dynamodb:us-east-1:123456789012:table/orders",
            ],
            ["s3:GetObject", "dynamodb:PutItem"],
        ),
    )

    assert ids(graph) == [TABLE, BUCKET]
    assert node(graph, BUCKET).type == NodeType.DATASTORE
    assert [item.resource_name for item in node(graph, TABLE).evidence] == [
        "aws_dynamodb_table.orders"
    ]
    assert sorted(
        (edge.from_node, edge.to_node, edge.type.value, edge.reason)
        for edge in graph.edges
    ) == [
        (POLICY, TABLE, "writes", WRITING),
        (POLICY, BUCKET, "reads", READING),
    ]
    (edge,) = [item for item in graph.edges if item.type == EdgeType.READS]
    assert [item.resource_name for item in edge.evidence] == ["aws_iam_policy.data"]
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


def test_plan_names_a_datastore_of_a_module_by_its_address(tmp_path):
    graph = plan(
        tmp_path,
        bucket(module="module.storage."),
        planned_policy("arn:aws:s3:::ledger"),
    )

    assert grants(graph) == [
        ("datastore:aws_s3_bucket:module.storage.aws_s3_bucket.ledger", "reads")
    ]


def test_plan_matches_a_wildcard_against_every_planned_datastore(tmp_path):
    graph = plan(
        tmp_path,
        bucket(),
        bucket("logs", "logs-app"),
        table(),
        planned_policy(["arn:aws:s3:::l*", "*"], ["s3:Put*", "dynamodb:Get*"]),
    )

    assert grants(graph) == [(TABLE, "reads"), (BUCKET, "writes"), (LOGS, "writes")]


def test_plan_names_a_datastore_that_it_does_not_hold(tmp_path):
    graph = plan(tmp_path, bucket(), planned_policy("arn:aws:s3:::archive/*"))

    assert node(graph, "datastore:aws_s3_bucket:archive").evidence == []
    assert grants(graph) == [("datastore:aws_s3_bucket:archive", "reads")]
    assert gaps(graph) == []


def test_plan_finds_a_bucket_by_its_name_while_its_arn_is_unknown(tmp_path):
    new = bucket("main", unknown={"arn": True})
    del new["values"]["arn"]
    graph = plan(tmp_path, new, planned_policy("arn:aws:s3:::ledger/*"))

    assert grants(graph) == [("datastore:aws_s3_bucket:main", "reads")]
    assert ids(graph) == ["datastore:aws_s3_bucket:main"]


@pytest.mark.parametrize("mask", ["unknown", "sensitive"])
def test_plan_bucket_whose_name_is_withheld_is_reached_by_every_name_only(
    tmp_path, mask
):
    def scanned(directory, resource):
        withheld = bucket("main", **{mask: {"bucket": True, "arn": True}})
        if mask == "unknown":
            withheld["values"] = {}
        return plan(tmp_path / directory, withheld, planned_policy(resource))

    assert grants(scanned("a", "arn:aws:s3:::*")) == [
        ("datastore:aws_s3_bucket:main", "reads")
    ]
    named = scanned("b", "arn:aws:s3:::ledger/*")
    assert grants(named) == [("datastore:aws_s3_bucket:ledger", "reads")]
    assert gaps(named) == []
    patterned = scanned("c", "arn:aws:s3:::led*")
    assert grants(patterned) == []
    assert gaps(patterned) == [("aws_iam_policy.data", UNRESOLVED, MAY_NAME_BUCKET)]


def test_plan_name_that_is_the_label_of_another_bucket_does_not_resolve(tmp_path):
    graph = plan(
        tmp_path, bucket("ledger", "other"), planned_policy("arn:aws:s3:::ledger")
    )

    assert grants(graph) == []
    assert gaps(graph) == [
        (
            "aws_iam_policy.data",
            UNRESOLVED,
            "IAM policy grant is unresolved: the bucket ledger is not declared "
            "and shares its node ID with a declared resource",
        )
    ]


@pytest.mark.parametrize(
    "resource",
    [
        # What stands for a reference to a declared bucket inside the scan.
        "arn:aws:s3:::\x01datastore:aws_s3_bucket:main\x01",
        "arn:aws:s3:::\x01datastore:aws_s3_bucket:main\x01/*",
        # What stands for a part that Terraform fills in.
        "arn:aws:s3:::ledger/\x00",
        "\x02",
        "arn:aws:s3:::\x03/*",
    ],
)
def test_resource_with_a_control_character_of_the_scan_is_not_read(tmp_path, resource):
    # A plan is untrusted input, and these characters have a meaning while a
    # Resource is matched. One that carries them names nothing.
    graph = plan(tmp_path, bucket("main"), planned_policy(resource, "s3:*"))

    assert grants(graph) == []
    assert ids(graph) == ["datastore:aws_s3_bucket:main"]
    assert gaps(graph) == []


def test_plan_relates_an_inline_policy_and_a_block_of_a_role(tmp_path):
    trust = json.dumps({"Statement": []})
    graph = plan(
        tmp_path,
        bucket(),
        planned(
            "aws_iam_role",
            "app",
            {
                "name": "app",
                "assume_role_policy": trust,
                "inline_policy": [
                    {"name": "write", "policy": document("*", "s3:PutObject")}
                ],
            },
        ),
        planned(
            "aws_iam_role_policy",
            "read",
            {"name": "read", "role": "app", "policy": document("arn:aws:s3:::ledger")},
        ),
    )

    assert grants(graph, "boundary:iam_policy_inline:read") == READS
    assert grants(graph, "boundary:iam_policy_inline:app:write") == WRITES


def test_plan_document_that_is_withheld_relates_nothing(tmp_path):
    withheld = planned(
        "aws_iam_policy", "data", {"name": "data"}, unknown={"policy": True}
    )
    graph = plan(tmp_path, bucket(), withheld)

    assert grants(graph) == []
    assert [code for _, code, _ in gaps(graph)] == ["terraform.plan_value_unavailable"]


def test_plan_wildcard_that_is_not_an_arn_is_a_gap(tmp_path):
    graph = plan(tmp_path, bucket(), planned_policy("arn:aws:s3*"))

    assert grants(graph) == []
    assert gaps(graph) == [("aws_iam_policy.data", UNRESOLVED, NOT_AN_ARN)]


# Scoring.


def findings(tmp_path, base, head):
    before = source(tmp_path / "base", base)
    after = source(tmp_path / "head", head)
    risk = assess_diff_risk(compute_diff(before, after), after)
    return {item["id"]: item for item in risk["findings"]}


ROLE = """
resource "aws_iam_role" "app" {
  name = "app"
}
"""
ATTACHED = """
resource "aws_iam_role_policy_attachment" "app" {
  role       = aws_iam_role.app.name
  policy_arn = aws_iam_policy.data.arn
}
"""


def test_new_grant_on_a_datastore_is_a_high_finding(tmp_path):
    found = findings(
        tmp_path,
        LEDGER
        + managed(statement('"arn:aws:sqs:us-east-1:111122223333:jobs"', '"sqs:*"')),
        LEDGER + managed(statement("aws_s3_bucket.ledger.arn", '"s3:*"')),
    )

    for kind in ("reads", "writes"):
        finding = found[f"{POLICY}->{BUCKET}:{kind}"]
        assert (finding["change"], finding["score"], finding["severity"]) == (
            "added",
            6,
            "high",
        )
        assert finding["signals"] == [f"edge_type={kind}", "sensitive_destination"]


ARCHIVE = "datastore:aws_s3_bucket:archive"
EVERYTHING = managed(statement('"*"', '"s3:*"'))
ARCHIVE_READ = managed(statement('"arn:aws:s3:::archive/*"', '["s3:GetObject"]'))
ARCHIVE_WRITE = managed(statement('"arn:aws:s3:::archive/*"', '["s3:PutObject"]'))


def test_new_grant_on_a_bucket_outside_the_scan_is_a_high_finding(tmp_path):
    found = findings(
        tmp_path,
        managed(statement('"arn:aws:s3:::other/*"', '["s3:GetObject"]')),
        managed(
            statement(
                '["arn:aws:s3:::other/*", "arn:aws:s3:::archive/*"]', '["s3:GetObject"]'
            )
        ),
    )

    finding = found[f"{POLICY}->{ARCHIVE}:reads"]
    assert (finding["score"], finding["severity"]) == (6, "high")
    assert finding["signals"] == ["edge_type=reads", "sensitive_destination"]
    assert "grants_added=1" in found[POLICY]["signals"]


def test_narrowed_policy_that_names_a_bucket_outside_the_scan_adds_no_access(
    tmp_path,
):
    # The base allowed every action on every bucket, and had no node to
    # relate it to. Naming one bucket is a narrowing, and not a new grant.
    found = findings(tmp_path, EVERYTHING, ARCHIVE_READ)

    finding = found[f"{POLICY}->{ARCHIVE}:reads"]
    assert (finding["change"], finding["score"], finding["severity"]) == (
        "added",
        1,
        "low",
    )
    assert finding["signals"] == ["edge_type=reads", "access_not_widened"]
    assert "access_not_widened" in found[POLICY]["signals"]
    assert found[ARCHIVE]["score"] == 1


def test_narrowed_policy_that_writes_a_bucket_outside_the_scan_adds_no_access(
    tmp_path,
):
    found = findings(tmp_path, EVERYTHING, ARCHIVE_WRITE)

    assert [key for key in found if key.startswith(f"{POLICY}->")] == [
        f"{POLICY}->{ARCHIVE}:writes"
    ]
    finding = found[f"{POLICY}->{ARCHIVE}:writes"]
    assert (finding["score"], finding["severity"]) == (1, "low")
    assert finding["signals"] == ["edge_type=writes", "access_not_widened"]


def test_narrowed_policy_that_reaches_a_declared_bucket_of_the_base_adds_no_access(
    tmp_path,
):
    # The name of the bucket was not written in the base, so only the head
    # can tell that the document names it.
    def stores(name):
        return f'resource "aws_s3_bucket" "ledger" {{\n  bucket = {name}\n}}\n'

    found = findings(
        tmp_path,
        stores("var.name")
        + managed(
            statement('"arn:aws:s3:::ledger/*"', '["s3:GetObject", "s3:PutObject"]')
        ),
        stores('"ledger"')
        + managed(statement('"arn:aws:s3:::ledger/*"', '["s3:GetObject"]')),
    )

    finding = found[f"{POLICY}->{BUCKET}:reads"]
    assert (finding["score"], finding["signals"]) == (
        1,
        ["edge_type=reads", "access_not_widened"],
    )


def test_narrowed_policy_that_reaches_a_new_declared_bucket_scores_in_full(tmp_path):
    # A bucket that the change declares is new to the reach of the policy,
    # and editing the policy in the same change does not lower its score.
    found = findings(
        tmp_path,
        EVERYTHING,
        LEDGER + managed(statement('"arn:aws:s3:::ledger/*"', '["s3:GetObject"]')),
    )

    finding = found[f"{POLICY}->{BUCKET}:reads"]
    assert "access_not_widened" in found[POLICY]["signals"]
    assert (finding["score"], finding["severity"]) == (6, "high")
    assert finding["signals"] == ["edge_type=reads", "sensitive_destination"]


def test_unchanged_policy_that_reaches_a_new_bucket_scores_in_full(tmp_path):
    found = findings(tmp_path, EVERYTHING, LEDGER + EVERYTHING)

    assert POLICY not in found
    for kind in ("reads", "writes"):
        finding = found[f"{POLICY}->{BUCKET}:{kind}"]
        assert (finding["score"], finding["severity"]) == (6, "high")


@pytest.mark.parametrize(
    "base, head",
    [
        # A Deny is removed, which the comparison does not read as a narrowing.
        (
            managed(
                statement('"*"', '"s3:*"'),
                statement('"arn:aws:s3:::archive/*"', '"s3:*"', Effect='"Deny"'),
            ),
            ARCHIVE_READ,
        ),
        # The base does not say which resource it allows.
        (managed(statement("var.everything", '"s3:*"')), ARCHIVE_READ),
        # Another action is added beside the narrowed one.
        (
            managed(statement('"arn:aws:s3:::other/*"', '"s3:*"')),
            managed(
                statement('"arn:aws:s3:::other/*"', '["s3:GetObject"]'),
                statement('"arn:aws:s3:::archive/*"', '["s3:GetObject"]'),
            ),
        ),
    ],
)
def test_policy_change_that_is_not_a_known_narrowing_scores_in_full(
    tmp_path, base, head
):
    found = findings(tmp_path, base, head)

    finding = found[f"{POLICY}->{ARCHIVE}:reads"]
    assert "access_not_widened" not in found[POLICY]["signals"]
    assert (finding["score"], finding["signals"]) == (
        6,
        ["edge_type=reads", "sensitive_destination"],
    )


def test_role_whose_trust_is_narrowed_keeps_the_score_of_a_new_attachment(tmp_path):
    # The role is known to add no grant of its own, and that says nothing
    # about a policy that it gains.
    def role(services):
        return f"""
resource "aws_iam_role" "app" {{
  name = "app"
  assume_role_policy = jsonencode({{
    Statement = [{{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = {{ Service = {services} }}
    }}]
  }})
}}
"""

    policy = LEDGER + managed(statement("aws_s3_bucket.ledger.arn"))
    found = findings(
        tmp_path,
        policy + role('["ec2.amazonaws.com", "lambda.amazonaws.com"]'),
        policy + role('["ec2.amazonaws.com"]') + ATTACHED,
    )

    assert "access_not_widened" in found["identity:iam_role:app"]["signals"]
    finding = found[f"identity:iam_role:app->{POLICY}:crosses_boundary"]
    assert (finding["score"], finding["severity"]) == (7, "high")
    assert "access_not_widened" not in finding["signals"]


@pytest.mark.parametrize("action", ['"s3:GetObject"', '"s3:PutObject"'])
def test_role_that_gains_a_policy_with_a_grant_on_a_datastore_scores_higher(
    tmp_path, action
):
    def attachment(directory, resource, action):
        text = LEDGER + ROLE + managed(statement(resource, action))
        found = findings(tmp_path / directory, text, text + ATTACHED)
        return found[f"identity:iam_role:app->{POLICY}:crosses_boundary"]

    to_datastore = attachment("a", '"${aws_s3_bucket.ledger.arn}/*"', action)
    elsewhere = attachment(
        "b", '"arn:aws:sqs:us-east-1:111122223333:jobs"', '"sqs:SendMessage"'
    )

    assert (elsewhere["score"], elsewhere["severity"]) == (4, "medium")
    assert "sensitive_destination" not in elsewhere["signals"]
    assert (to_datastore["score"], to_datastore["severity"]) == (7, "high")
    assert "sensitive_destination" in to_datastore["signals"]


# A policy rule.

GRANT_POLICY = ROOT / "examples" / "policies" / "no_new_datastore_grant.rego"


@pytest.fixture
def opa():
    if not shutil.which("opa"):
        if os.environ.get("BOUNDARYDIFF_REQUIRE_OPA") == "1":
            pytest.fail("OPA is required by this validation run")
        pytest.skip("OPA executable not found")


def run(*arguments):
    return CliRunner().invoke(app, [str(item) for item in arguments])


def diffed(tmp_path, base, head):
    for name, text in (("base", base), ("head", head)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_text(text, encoding="utf-8")
        result = run("scan", "--path", tmp_path / name, "--out", tmp_path / f"o-{name}")
        assert result.exit_code == 0, result.output
    result = run(
        "diff",
        "--base",
        tmp_path / "o-base",
        "--head",
        tmp_path / "o-head",
        "--out",
        tmp_path / "diff",
    )
    assert result.exit_code == 0, result.output
    return tmp_path / "diff" / "diff.json"


def decided(diff):
    """The decision of the example policy on a diff of diffed.

    The score of a grant depends on a bucket that the change leaves as it
    is, so the policy command is given the two scans to compute it from.
    """
    scans = diff.parent.parent
    return run(
        "policy",
        "--diff",
        diff,
        "--policy",
        GRANT_POLICY,
        "--base-snapshot",
        scans / "o-base" / "boundaries.json",
        "--head-snapshot",
        scans / "o-head" / "boundaries.json",
    )


def test_example_policy_refuses_a_new_grant_on_a_datastore(tmp_path, opa):
    diff = diffed(
        tmp_path,
        LEDGER
        + managed(statement('"arn:aws:sqs:us-east-1:111122223333:jobs"', '"sqs:*"')),
        LEDGER
        + managed(statement('"${aws_s3_bucket.ledger.arn}/*"', '"s3:PutObject"')),
    )

    result = decided(diff)

    assert result.exit_code == 1, result.output
    assert f"'{POLICY}' is newly allowed to write '{BUCKET}'" in result.output


def test_example_policy_passes_a_policy_that_names_what_it_already_allowed(
    tmp_path, opa
):
    diff = diffed(
        tmp_path,
        managed(statement('"*"', '"s3:*"')),
        managed(statement('"arn:aws:s3:::archive/*"', '"s3:PutObject"')),
    )
    added = json.loads(diff.read_text(encoding="utf-8"))["added_edges"]
    assert [(edge["to_node"], edge["type"]) for edge in added] == [
        ("datastore:aws_s3_bucket:archive", "writes")
    ]

    result = decided(diff)

    assert result.exit_code == 0, result.output


def test_example_policy_passes_a_new_grant_that_only_reads(tmp_path, opa):
    diff = diffed(
        tmp_path,
        LEDGER
        + managed(statement('"arn:aws:sqs:us-east-1:111122223333:jobs"', '"sqs:*"')),
        LEDGER
        + managed(statement('"${aws_s3_bucket.ledger.arn}/*"', '"s3:GetObject"')),
    )

    result = decided(diff)

    assert result.exit_code == 0, result.output


def test_example_policy_passes_a_change_without_a_new_grant(tmp_path, opa):
    text = LEDGER + managed(statement('"${aws_s3_bucket.ledger.arn}/*"'))
    diff = diffed(tmp_path, text, text + ROLE + ATTACHED)

    result = decided(diff)

    assert result.exit_code == 0, result.output


# The documentation.


def test_readme_no_longer_says_that_a_bucket_is_not_a_datastore():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    formats = (ROOT / "docs" / "formats.md").read_text(encoding="utf-8")

    assert "issues/68" not in readme
    for text in (
        "datastore:aws_s3_bucket:",
        "datastore:aws_dynamodb_table:",
        UNRESOLVED,
        "no_new_datastore_grant.rego",
    ):
        assert text in readme
    for text in (
        "`datastore:aws_s3_bucket:<name>`",
        "`datastore:aws_dynamodb_table:<name>`",
        f"`{UNRESOLVED}`",
    ):
        assert text in formats
