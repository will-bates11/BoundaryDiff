"""Grants on buckets and tables that the directory of a policy does not declare.

A bucket name is unique, so an ARN that states one means the bucket of that
name wherever the scan declares it. A table name is unique only in an account
and a region, and two directories can be two of those. A data source that
states a name stands for the ARN of that name.
"""

import json

import pytest

from boundarydiff.parsers.terraform import parse_terraform_files

UNRESOLVED = "terraform.datastore_grant_unresolved"
NOT_WRITTEN = "IAM policy grant is unresolved: a Resource is not written out"


def scan(tmp_path, **directories):
    """Scan one file for each directory, whose name has _ for a slash."""
    for name, text in directories.items():
        folder = tmp_path if name == "root" else tmp_path / name.replace("_", "/")
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "main.tf").write_text(text, encoding="utf-8")
    return parse_terraform_files(str(tmp_path))


def policy(resource, action="s3:GetObject", label="data"):
    return (
        f'resource "aws_iam_policy" "{label}" {{\n  policy = jsonencode({{\n'
        f'    Statement = [{{ Effect = "Allow", Action = "{action}", '
        f"Resource = {resource} }}]\n  }})\n}}\n"
    )


def bucket(name="ledger", label="ledger"):
    return f'resource "aws_s3_bucket" "{label}" {{\n  bucket = "{name}"\n}}\n'


def table(name="orders", label="orders"):
    return f'resource "aws_dynamodb_table" "{label}" {{\n  name = "{name}"\n}}\n'


def data(kind, argument, value, label="shared"):
    return f'data "{kind}" "{label}" {{\n  {argument} = {value}\n}}\n'


def grants(graph):
    return sorted(
        (edge.from_node.rpartition(":")[2], edge.to_node, edge.type.value)
        for edge in graph.edges
        if edge.type.value in ("reads", "writes")
    )


def stores(graph):
    return sorted(node.id for node in graph.nodes if node.id.startswith("datastore:"))


def gaps(graph):
    return [(gap.code, gap.resource, gap.message) for gap in graph.coverage.gaps]


LEDGER = '"arn:aws:s3:::ledger/*"'
STORED = "datastore:aws_s3_bucket:storage/ledger"


def test_reproduction(tmp_path):
    graph = scan(
        tmp_path,
        storage=bucket(),
        iam=data("aws_s3_bucket", "bucket", '"shared"')
        + policy(LEDGER, label="a")
        + policy('"${data.aws_s3_bucket.shared.arn}/*"', "s3:PutObject", "b")
        + policy('"*"', "s3:ListBucket", "c"),
    )

    assert grants(graph) == [
        ("iam/a", STORED, "reads"),
        ("iam/b", "datastore:aws_s3_bucket:shared", "writes"),
    ]
    assert stores(graph) == ["datastore:aws_s3_bucket:shared", STORED]
    assert gaps(graph) == []


# A bucket of another directory.


@pytest.mark.parametrize("iam, storage", [("a", "b"), ("b", "a"), ("root", "b")])
def test_order_of_the_directories_does_not_matter(tmp_path, iam, storage):
    graph = scan(tmp_path, **{iam: policy(LEDGER), storage: bucket(label="own")})

    assert [item[1:] for item in grants(graph)] == [
        (f"datastore:aws_s3_bucket:{storage}/own", "reads")
    ]
    assert len(stores(graph)) == 1


def test_bucket_of_the_scan_path_whose_label_is_not_its_name(tmp_path):
    graph = scan(tmp_path, root=bucket(label="own"), iam=policy(LEDGER))

    assert grants(graph) == [("iam/data", "datastore:aws_s3_bucket:own", "reads")]
    assert stores(graph) == ["datastore:aws_s3_bucket:own"]


def test_label_of_the_scan_path_does_not_hide_the_bucket_of_that_name(tmp_path):
    # The scan path declares another bucket under the label.
    graph = scan(tmp_path, root=bucket("other"), storage=bucket(), iam=policy(LEDGER))

    assert grants(graph) == [("iam/data", STORED, "reads")]
    assert gaps(graph) == []


def test_bucket_of_the_own_directory_comes_first(tmp_path):
    graph = scan(tmp_path, storage=bucket(), iam=bucket(label="own") + policy(LEDGER))

    assert grants(graph) == [("iam/data", "datastore:aws_s3_bucket:iam/own", "reads")]


def test_bucket_that_two_directories_declare_is_related_in_both(tmp_path):
    graph = scan(tmp_path, a=bucket(), b=bucket(), iam=policy(LEDGER))

    assert [item[1] for item in grants(graph)] == [
        "datastore:aws_s3_bucket:a/ledger",
        "datastore:aws_s3_bucket:b/ledger",
    ]


def test_bucket_whose_name_is_a_local(tmp_path):
    named = (
        'locals {\n  name = "ledger"\n}\n'
        'resource "aws_s3_bucket" "ledger" {\n  bucket = local.name\n}\n'
    )
    graph = scan(tmp_path, storage=named, iam=policy(LEDGER))

    assert grants(graph) == [("iam/data", STORED, "reads")]


@pytest.mark.parametrize("name", ["var.name", '"${var.env}-ledger"'])
def test_bucket_whose_name_is_not_known_is_not_the_one(tmp_path, name):
    unnamed = f'resource "aws_s3_bucket" "ledger" {{\n  bucket = {name}\n}}\n'
    graph = scan(tmp_path, storage=unnamed, iam=policy(LEDGER))

    assert grants(graph) == [("iam/data", "datastore:aws_s3_bucket:ledger", "reads")]


@pytest.mark.parametrize(
    "resource",
    ['"*"', '"arn:aws:s3:::*"', '"arn:aws:s3:::led*"', '"arn:aws:s3:::l?dger/*"'],
)
def test_wildcard_stays_in_its_directory(tmp_path, resource):
    # Two directories can be two accounts.
    graph = scan(tmp_path, storage=bucket(), iam=policy(resource))

    assert grants(graph) == []
    assert gaps(graph) == []


def test_excluded_resource_stays_in_its_directory(tmp_path):
    text = policy(LEDGER).replace("Resource =", "NotResource =")
    graph = scan(tmp_path, storage=bucket("other"), iam=text)

    assert grants(graph) == []


def test_table_that_other_directories_declare_is_a_node_by_name(tmp_path):
    written = '"arn:aws:dynamodb:us-east-1:123456789012:table/orders"'
    graph = scan(
        tmp_path,
        staging=table(),
        production=table(),
        iam=policy(written, "dynamodb:GetItem"),
    )

    assert grants(graph) == [
        ("iam/data", "datastore:aws_dynamodb_table:orders", "reads")
    ]
    assert len(stores(graph)) == 3


def test_name_of_a_table_is_not_that_of_a_bucket(tmp_path):
    graph = scan(tmp_path, storage=table("ledger"), iam=policy(LEDGER))

    assert grants(graph) == [("iam/data", "datastore:aws_s3_bucket:ledger", "reads")]


# A data source.


@pytest.mark.parametrize(
    "kind, argument, action, resource",
    [
        ("aws_s3_bucket", "bucket", "s3:GetObject", "data.aws_s3_bucket.shared.arn"),
        (
            "aws_s3_bucket",
            "bucket",
            "s3:GetObject",
            '"arn:aws:s3:::${data.aws_s3_bucket.shared.id}/*"',
        ),
        (
            "aws_s3_bucket",
            "bucket",
            "s3:GetObject",
            '"arn:aws:s3:::${data.aws_s3_bucket.shared.bucket}/*"',
        ),
        (
            "aws_dynamodb_table",
            "name",
            "dynamodb:GetItem",
            "data.aws_dynamodb_table.shared.arn",
        ),
        (
            "aws_dynamodb_table",
            "name",
            "dynamodb:GetItem",
            '"${data.aws_dynamodb_table.shared.arn}/index/*"',
        ),
        (
            "aws_dynamodb_table",
            "name",
            "dynamodb:GetRecords",
            "data.aws_dynamodb_table.shared.stream_arn",
        ),
        (
            "aws_dynamodb_table",
            "name",
            "dynamodb:GetItem",
            '"arn:aws:dynamodb:*:*:table/${data.aws_dynamodb_table.shared.name}"',
        ),
    ],
)
def test_data_source_that_states_the_name(tmp_path, kind, argument, action, resource):
    graph = scan(
        tmp_path, iam=data(kind, argument, '"found"') + policy(resource, action)
    )

    assert grants(graph) == [("iam/data", f"datastore:{kind}:found", "reads")]
    assert gaps(graph) == []


ARN = "data.aws_s3_bucket.shared.arn"


def test_data_source_with_an_index(tmp_path):
    graph = scan(
        tmp_path,
        iam=data("aws_s3_bucket", "bucket", '"found"')
        + policy('"${data.aws_s3_bucket.shared[0].arn}/*"'),
    )

    assert grants(graph) == [("iam/data", "datastore:aws_s3_bucket:found", "reads")]


def test_data_source_of_a_bucket_that_the_scan_declares(tmp_path):
    lookup = data("aws_s3_bucket", "bucket", '"ledger"')
    own = scan(tmp_path / "a", iam=lookup + bucket(label="own") + policy(ARN))
    other = scan(tmp_path / "b", storage=bucket(), iam=lookup + policy(ARN))

    assert grants(own) == [("iam/data", "datastore:aws_s3_bucket:iam/own", "reads")]
    assert grants(other) == [("iam/data", STORED, "reads")]


def test_data_source_whose_name_is_a_local_and_that_a_local_stands_for(tmp_path):
    names = f'locals {{\n  name = "found"\n  target = {ARN}\n}}\n'
    graph = scan(
        tmp_path,
        iam=names
        + data("aws_s3_bucket", "bucket", "local.name")
        + policy("local.target"),
    )

    assert grants(graph) == [("iam/data", "datastore:aws_s3_bucket:found", "reads")]


@pytest.mark.parametrize(
    "lookup",
    [
        data("aws_s3_bucket", "bucket", "var.name"),
        data("aws_s3_bucket", "bucket", '"${var.env}-ledger"'),
        data("aws_s3_bucket", "bucket", "7"),
        # A name with a wildcard or a slash is not that of a bucket.
        data("aws_s3_bucket", "bucket", '"*"'),
        data("aws_s3_bucket", "bucket", '"led?er"'),
        data("aws_s3_bucket", "bucket", '"ledger/key"'),
        data("aws_s3_bucket", "bucket", '""'),
        data("aws_s3_bucket", "region", '"us-east-1"'),
        # Two names, so the reference is to neither.
        data("aws_s3_bucket", "bucket", '"one"')
        + data("aws_s3_bucket", "bucket", '"two"'),
        data("aws_s3_bucket", "bucket", '"found"', "other"),
        "",
    ],
)
def test_data_source_that_states_no_name_is_a_gap(tmp_path, lookup):
    graph = scan(tmp_path, iam=lookup + policy(ARN))

    assert grants(graph) == []
    assert gaps(graph) == [(UNRESOLVED, "data", NOT_WRITTEN)]


@pytest.mark.parametrize(
    "resource",
    [
        "data.aws_s3_bucket.shared.region",
        "data.aws_s3_bucket.shared",
        "data.aws_s3_bucket.shared.arn.more",
        '"${data.aws_s3_bucket.shared.arn == "x"}"',
        # The name is no ARN of the other type.
        "data.aws_dynamodb_table.shared.arn",
    ],
)
def test_other_values_of_a_data_source_are_gaps(tmp_path, resource):
    graph = scan(
        tmp_path,
        iam=data("aws_s3_bucket", "bucket", '"found"') + policy(resource),
    )

    assert grants(graph) == []
    assert [code for code, _, _ in gaps(graph)] == [UNRESOLVED]


def test_data_source_is_known_in_its_directory_alone(tmp_path):
    graph = scan(tmp_path, a=data("aws_s3_bucket", "bucket", '"found"'), b=policy(ARN))

    assert grants(graph) == []
    assert [code for code, _, _ in gaps(graph)] == [UNRESOLVED]


def test_json_syntax_is_read_alike(tmp_path):
    (tmp_path / "main.tf.json").write_text(
        json.dumps(
            {
                "data": {"aws_s3_bucket": {"shared": {"bucket": "found"}}},
                "resource": {
                    "aws_iam_policy": {
                        "data": {
                            "policy": json.dumps(
                                {
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Action": "s3:GetObject",
                                            "Resource": "${data.aws_s3_bucket.shared.arn}/*",
                                        }
                                    ]
                                }
                            )
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    graph = parse_terraform_files(str(tmp_path))

    assert grants(graph) == [("data", "datastore:aws_s3_bucket:found", "reads")]


@pytest.mark.parametrize(
    "text",
    [
        'resource = "x"',
        'resource {\n  aws_s3_bucket = "x"\n}',
        'resource "aws_s3_bucket" {\n  ledger = "x"\n}',
    ],
)
def test_resource_of_another_shape_is_refused(tmp_path, text):
    with pytest.raises(ValueError, match="invalid Terraform resource shape"):
        scan(tmp_path, storage=text + "\n", iam=policy(LEDGER))


@pytest.mark.parametrize(
    "text",
    [
        'data = "x"',
        'data {\n  aws_s3_bucket = "x"\n}',
        'data "aws_s3_bucket" {\n  shared = "x"\n}',
    ],
)
def test_data_source_of_another_shape_states_no_name(tmp_path, text):
    graph = scan(tmp_path, iam=text + "\n" + policy(ARN))

    assert grants(graph) == []
    assert gaps(graph) == [(UNRESOLVED, "data", NOT_WRITTEN)]
