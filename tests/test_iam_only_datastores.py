"""Datastores other than buckets and DynamoDB tables that IAM alone reaches.

Aurora DSQL, Keyspaces, Timestream for LiveAnalytics, S3 Tables and S3 Vectors
have no security group, so what reaches one is read from the IAM policies.
The ARN of a Keyspaces or Timestream table holds two names.
"""

import json

import pytest

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import NodeType
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan

UNRESOLVED = "terraform.datastore_grant_unresolved"
POLICY = "boundary:iam_policy:data"
REGION = "us-east-1:123456789012"
# Type -> its arguments, its ARN, and an action that reads and one that writes.
STORES = {
    "aws_dsql_cluster": ({}, f"arn:aws:dsql:{REGION}:cluster/abc", None, None),
    "aws_keyspaces_table": (
        {"keyspace_name": "shop", "table_name": "orders"},
        f"arn:aws:cassandra:{REGION}:/keyspace/shop/table/orders",
        "cassandra:Select",
        "cassandra:Modify",
    ),
    "aws_timestreamwrite_table": (
        {"database_name": "shop", "table_name": "orders"},
        f"arn:aws:timestream:{REGION}:database/shop/table/orders",
        "timestream:Select",
        "timestream:WriteRecords",
    ),
    "aws_s3_directory_bucket": (
        {"bucket": "shop--use1-az4--x-s3"},
        f"arn:aws:s3express:{REGION}:bucket/shop--use1-az4--x-s3",
        "s3express:GetBucketPolicy",
        "s3express:PutBucketPolicy",
    ),
    "aws_s3tables_table_bucket": (
        {"name": "shop"},
        f"arn:aws:s3tables:{REGION}:bucket/shop",
        "s3tables:GetTableData",
        "s3tables:PutTableData",
    ),
    "aws_s3vectors_vector_bucket": (
        {"vector_bucket_name": "shop"},
        f"arn:aws:s3vectors:{REGION}:bucket/shop",
        "s3vectors:QueryVectors",
        "s3vectors:PutVectors",
    ),
}
NAMED = sorted(set(STORES) - {"aws_dsql_cluster"})
ARN = {"aws_s3vectors_vector_bucket": "vector_bucket_arn"}
TABLES = ["aws_keyspaces_table", "aws_timestreamwrite_table"]


def store(kind, label="x", **changes):
    arguments = {**STORES[kind][0], **changes}
    lines = "".join(
        f"  {key} = {value if value.startswith('var.') else json.dumps(value)}\n"
        for key, value in arguments.items()
    )
    return f'resource "{kind}" "{label}" {{\n{lines}}}\n'


def grant(resource, action, quote=True):
    listed = json.dumps(resource) if quote else resource
    return (
        'resource "aws_iam_policy" "data" {\n  policy = jsonencode({ Statement = [{\n'
        f'    Effect = "Allow"\n    Action = {json.dumps(action)}\n'
        f"    Resource = {listed}\n  }}] }})\n}}\n"
    )


def source(tmp_path, text):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "main.tf").write_bytes(text.encode("utf-8"))
    return parse_terraform_files(str(tmp_path))


def grants(graph):
    return sorted(
        (edge.to_node, edge.type.value)
        for edge in graph.edges
        if edge.from_node == POLICY
    )


def gaps(graph):
    return [(gap.code, gap.resource) for gap in graph.coverage.gaps]


def causes(graph):
    return [gap.message for gap in graph.coverage.gaps]


def of(kind, *kinds, label="x"):
    return [(f"datastore:{kind}:{label}", access) for access in kinds]


def test_reproduction(tmp_path):
    graph = source(
        tmp_path,
        """
resource "aws_dsql_cluster" "ledger" {}

resource "aws_iam_role" "app" {
  name               = "app"
  assume_role_policy = "{}"
}

resource "aws_iam_role_policy" "ledger" {
  name = "ledger"
  role = aws_iam_role.app.id
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = "dsql:DbConnectAdmin", Resource = aws_dsql_cluster.ledger.arn }]
  })
}
""",
    )

    # A connection both reads and writes, and its name says neither.
    assert sorted(
        (edge.to_node, edge.type.value)
        for edge in graph.edges
        if edge.from_node == "boundary:iam_policy_inline:ledger"
    ) == of("aws_dsql_cluster", "reads", "writes", label="ledger")
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


@pytest.mark.parametrize("kind", sorted(STORES))
def test_each_type_is_a_datastore(tmp_path, kind):
    graph = source(tmp_path, store(kind))

    (node,) = graph.nodes
    assert (node.id, node.type) == (f"datastore:{kind}:x", NodeType.DATASTORE)
    assert graph.edges == []
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


@pytest.mark.parametrize("kind", NAMED)
@pytest.mark.parametrize("end", ["", "/*", "*"])
def test_reads_and_writes_of_each_type(tmp_path, kind, end):
    _, arn, reads, writes = STORES[kind]
    by_name = source(tmp_path / "a", store(kind) + grant(arn + end, reads))
    reference = f"${{{kind}.x.{ARN.get(kind, 'arn')}}}{end}"
    by_reference = source(tmp_path / "b", store(kind) + grant(reference, writes))
    both = source(tmp_path / "c", store(kind) + grant("*", reads.split(":")[0] + ":*"))

    assert grants(by_name) == of(kind, "reads")
    assert grants(by_reference) == of(kind, "writes")
    assert grants(both) == of(kind, "reads", "writes")
    assert gaps(by_name) == gaps(by_reference) == gaps(both) == []


@pytest.mark.parametrize(
    "action, kinds",
    [
        ("dsql:DbConnect", ["reads", "writes"]),
        ("dsql:DbConnect*", ["reads", "writes"]),
        ("dsql:Db*", ["reads", "writes"]),
        ("dsql:GetCluster", ["reads"]),
        ("dsql:DeleteCluster", ["writes"]),
        ("dynamodb:GetItem", []),
        ("rds-db:connect", []),
    ],
)
def test_actions_of_a_dsql_cluster(tmp_path, action, kinds):
    graph = source(
        tmp_path,
        store("aws_dsql_cluster") + grant("${aws_dsql_cluster.x.arn}", action),
    )

    assert grants(graph) == of("aws_dsql_cluster", *kinds)


@pytest.mark.parametrize(
    "action, kinds",
    [
        # The session reads and writes the objects. Whether it may do both is
        # a condition, which is not evaluated.
        ("s3express:CreateSession", ["reads", "writes"]),
        ("s3express:Create*", ["reads", "writes"]),
        ("s3express:DeleteBucket", ["writes"]),
        ("s3express:ListAllMyDirectoryBuckets", ["reads"]),
        ("s3:*", []),
        ("s3:GetObject", []),
    ],
)
def test_actions_of_a_directory_bucket(tmp_path, action, kinds):
    kind = "aws_s3_directory_bucket"
    graph = source(tmp_path, store(kind) + grant("${" + kind + ".x.arn}", action))

    assert grants(graph) == of(kind, *kinds)


def test_directory_bucket_and_bucket_are_apart(tmp_path):
    kind = "aws_s3_directory_bucket"
    text = store(kind) + 'resource "aws_s3_bucket" "x" {\n  bucket = "shop"\n}\n'
    graph = source(tmp_path / "a", text + grant("arn:aws:s3:::*", "s3:GetObject"))
    session = source(tmp_path / "b", text + grant("*", "s3express:CreateSession"))

    assert grants(graph) == of("aws_s3_bucket", "reads")
    assert grants(session) == of(kind, "reads", "writes")


@pytest.mark.parametrize(
    "kind, action, access",
    [
        ("aws_keyspaces_table", "cassandra:SelectMultiRegionResource", "reads"),
        ("aws_keyspaces_table", "cassandra:Drop", "writes"),
        ("aws_timestreamwrite_table", "timestream:Unload", "reads"),
        ("aws_timestreamwrite_table", "timestream:PrepareQuery", "reads"),
        ("aws_timestreamwrite_table", "timestream:DeleteTable", "writes"),
        ("aws_s3vectors_vector_bucket", "s3vectors:ListVectors", "reads"),
        ("aws_s3vectors_vector_bucket", "s3vectors:DeleteVectors", "writes"),
    ],
)
def test_actions_that_the_services_name_in_their_own_way(
    tmp_path, kind, action, access
):
    graph = source(tmp_path, store(kind) + grant(STORES[kind][1], action))

    assert grants(graph) == of(kind, access)


@pytest.mark.parametrize("action", ["s3:Select*", "s3:Prepare*", "dynamodb:Unload"])
def test_words_of_one_service_are_not_those_of_another(tmp_path, action):
    text = 'resource "aws_s3_bucket" "x" {}\nresource "aws_dynamodb_table" "x" {}\n'
    graph = source(tmp_path, text + grant("*", action))

    assert {access for _, access in grants(graph)} == {"writes"}


# The two names of a table.


def resource_of(kind, container, table):
    arn = STORES[kind][1]
    return arn.replace("shop", container).replace("orders", table)


@pytest.mark.parametrize("kind", TABLES)
@pytest.mark.parametrize(
    "container, table, matches",
    [
        ("shop", "*", True),
        ("*", "*", True),
        ("sh*", "orders", True),
        ("shop", "ord?rs", True),
        ("other", "*", False),
        ("shop", "refunds*", False),
    ],
)
def test_wildcard_in_the_name_of_a_table(tmp_path, kind, container, table, matches):
    resource = resource_of(kind, container, table)
    graph = source(tmp_path, store(kind) + grant(resource, STORES[kind][2]))

    assert grants(graph) == (of(kind, "reads") if matches else [])
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", TABLES)
def test_keyspace_or_database_with_all_that_is_in_it(tmp_path, kind):
    arn = STORES[kind][1]
    container = arn[: arn.index("shop") + len("shop")]
    everything = source(
        tmp_path / "a", store(kind) + grant(container + "/*", STORES[kind][2])
    )
    # The keyspace or the database itself is no table.
    alone = source(tmp_path / "b", store(kind) + grant(container, STORES[kind][2]))

    assert grants(everything) == of(kind, "reads")
    assert grants(alone) == []
    assert gaps(everything) == gaps(alone) == []


@pytest.mark.parametrize("kind", TABLES)
def test_table_of_the_same_name_elsewhere_is_another(tmp_path, kind):
    resource = resource_of(kind, "archive", "orders")
    graph = source(tmp_path, store(kind) + grant(resource, STORES[kind][2]))

    node_id = f"datastore:{kind}:archive/table/orders"
    assert grants(graph) == [(node_id, "reads")]
    (named,) = [node for node in graph.nodes if node.id == node_id]
    assert (named.name, named.evidence) == ("archive/table/orders", [])


@pytest.mark.parametrize("kind", TABLES)
@pytest.mark.parametrize("container", ["shop", "${var.container}"])
def test_reference_to_the_name_of_a_table_in_an_arn(tmp_path, kind, container):
    resource = resource_of(kind, container, f"${{{kind}.x.table_name}}")
    graph = source(tmp_path, store(kind) + grant(resource, STORES[kind][2]))

    assert grants(graph) == of(kind, "reads")
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", TABLES)
@pytest.mark.parametrize(
    "container, table",
    [
        ("${var.container}", "orders"),
        ("${var.container}", "*"),
        ("shop", "${var.table}"),
        # The ID that Terraform gives one is not its name.
        ("shop", "${KIND.x.id}"),
        ("shop", "v1-${KIND.x.table_name}"),
        ("shop", "${KIND.missing.table_name}"),
    ],
)
def test_name_of_a_table_that_is_not_written_out(tmp_path, kind, container, table):
    resource = resource_of(kind, container, table.replace("KIND", kind))
    graph = source(tmp_path, store(kind) + grant(resource, STORES[kind][2]))

    assert grants(graph) == []
    assert gaps(graph) == [(UNRESOLVED, "data")]


@pytest.mark.parametrize("kind", TABLES)
@pytest.mark.parametrize("argument", [0, 1])
def test_wildcard_beside_a_table_whose_name_is_not_known(tmp_path, kind, argument):
    name = list(STORES[kind][0])[argument]
    resource = resource_of(kind, "shop", "*")
    graph = source(
        tmp_path, store(kind, **{name: "var.name"}) + grant(resource, STORES[kind][2])
    )

    assert grants(graph) == []
    assert causes(graph) == [
        "IAM policy grant is unresolved: a Resource with a wildcard may name a "
        "table whose name is not written out"
    ]


@pytest.mark.parametrize("kind", TABLES)
def test_empty_name_is_not_known(tmp_path, kind):
    container = list(STORES[kind][0])[0]
    resource = resource_of(kind, "s*", "orders")
    graph = source(
        tmp_path, store(kind, **{container: ""}) + grant(resource, STORES[kind][2])
    )

    assert gaps(graph) == [(UNRESOLVED, "data")]


@pytest.mark.parametrize("kind", TABLES)
def test_reference_to_one_of_two_tables_whose_names_are_not_known(tmp_path, kind):
    text = store(kind, table_name="var.a") + store(kind, "y", table_name="var.b")
    graph = source(tmp_path, text + grant(f"${{{kind}.x.arn}}", STORES[kind][2]))

    assert grants(graph) == of(kind, "reads")
    assert gaps(graph) == []


# Type -> what its tables are in, and the argument and attribute for its name.
CONTAINERS = {
    "aws_keyspaces_table": ("aws_keyspaces_keyspace", "name"),
    "aws_timestreamwrite_table": ("aws_timestreamwrite_database", "database_name"),
}


def in_container(kind, name='"shop"'):
    """A table that names what it is in by reference, as most are written."""
    container, attribute = CONTAINERS[kind]
    argument = list(STORES[kind][0])[0]
    return (
        f'resource "{container}" "c" {{\n  {attribute} = {name}\n}}\n'
        f'resource "{kind}" "x" {{\n  {argument} = {container}.c.{attribute}\n'
        '  table_name = "orders"\n}\n'
    )


@pytest.mark.parametrize("kind", TABLES)
@pytest.mark.parametrize(
    "resource",
    [
        "literal",
        "${CONTAINER.c.arn}/table/*",
        "${CONTAINER.c.arn}/*",
        "${CONTAINER.c.arn}/table/orders",
        "by name",
    ],
)
def test_reference_to_what_a_table_is_in(tmp_path, kind, resource):
    container, attribute = CONTAINERS[kind]
    resource = {
        "literal": STORES[kind][1],
        "by name": resource_of(kind, f"${{{container}.c.{attribute}}}", "*"),
    }.get(resource, resource.replace("CONTAINER", container))
    if kind == "aws_keyspaces_table":
        # The ARN of a keyspace ends with a slash.
        resource = resource.replace(".arn}/", ".arn}")
    graph = source(tmp_path, in_container(kind) + grant(resource, STORES[kind][2]))

    assert grants(graph) == of(kind, "reads")
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", TABLES)
@pytest.mark.parametrize("name", ["var.name", '"a*"', '"\\u0001x\\u0001"'])
def test_name_of_what_a_table_is_in_that_is_not_known(tmp_path, kind, name):
    container, _ = CONTAINERS[kind]
    resource = f"${{{container}.c.arn}}/table/*"
    graph = source(
        tmp_path, in_container(kind, name) + grant(resource, STORES[kind][2])
    )

    assert grants(graph) == []
    assert gaps(graph) == [(UNRESOLVED, "data")]


@pytest.mark.parametrize("kind", TABLES)
@pytest.mark.parametrize("reference", ["CONTAINER.c.id", "CONTAINER.missing.arn"])
def test_other_reference_to_what_a_table_is_in(tmp_path, kind, reference):
    container, _ = CONTAINERS[kind]
    resource = "${" + reference.replace("CONTAINER", container) + "}/table/*"
    graph = source(tmp_path, in_container(kind) + grant(resource, STORES[kind][2]))

    assert grants(graph) == []
    assert gaps(graph) == [(UNRESOLVED, "data")]


# An index of a vector bucket and a table of a table bucket.

INDEX = """
resource "aws_s3vectors_index" "i" {
  index_name         = "i"
  vector_bucket_name = %s
}
"""
ICEBERG = """
resource "aws_s3tables_table" "t" {
  name             = "t"
  table_bucket_arn = %s
}
"""


NAMESPACE = """
resource "aws_s3tables_namespace" "n" {
  namespace        = "sales"
  table_bucket_arn = %s
}
"""
THROUGH = "aws_s3tables_namespace.n.table_bucket_arn"


@pytest.mark.parametrize(
    "resource",
    [
        "${aws_s3tables_table.t.arn}",
        "${aws_s3tables_table.t.table_bucket_arn}/table/*",
        "${aws_s3tables_namespace.n.table_bucket_arn}/*",
    ],
)
def test_bucket_that_is_named_through_a_namespace(tmp_path, resource):
    kind = "aws_s3tables_table_bucket"
    text = store(kind) + ICEBERG % THROUGH + grant(resource, STORES[kind][2])
    known = source(tmp_path / "a", text + NAMESPACE % f"{kind}.x.arn")

    assert grants(known) == of(kind, "reads")
    assert gaps(known) == []
    for index, named in enumerate(
        [
            "var.bucket",
            THROUGH,
            f'"x${{{THROUGH}}}"',
            "aws_s3tables_table.t.table_bucket_arn",
            "aws_s3tables_table.t.arn",
            '"x${aws_s3tables_table.t.arn}"',
        ]
    ):
        graph = source(tmp_path / str(index), text + NAMESPACE % named)
        assert grants(graph) == []
        assert gaps(graph) == [(UNRESOLVED, "data")]


@pytest.mark.parametrize(
    "kind, part, named, resource",
    [
        (
            "aws_s3vectors_vector_bucket",
            INDEX,
            "aws_s3vectors_vector_bucket.x.vector_bucket_name",
            "aws_s3vectors_index.i.index_arn",
        ),
        (
            "aws_s3vectors_vector_bucket",
            INDEX,
            '"shop"',
            "aws_s3vectors_index.i.index_arn",
        ),
        (
            "aws_s3tables_table_bucket",
            ICEBERG,
            "aws_s3tables_table_bucket.x.arn",
            "aws_s3tables_table.t.arn",
        ),
    ],
)
def test_part_of_a_bucket_names_the_bucket(tmp_path, kind, part, named, resource):
    text = store(kind) + part % named
    graph = source(tmp_path, text + grant(resource, STORES[kind][2], quote=False))

    assert grants(graph) == of(kind, "reads")
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "named, resource",
    [
        ("var.bucket", "aws_s3vectors_index.i.index_arn"),
        ('"shop"', "aws_s3vectors_index.missing.index_arn"),
        ('"shop"', "aws_s3vectors_index.i.index_name"),
        ("aws_s3vectors_index.i.index_arn", "aws_s3vectors_index.i.index_arn"),
        # The characters that stand for a reference while a value is read.
        (
            '"\\u0001datastore:aws_s3vectors_vector_bucket:x\\u0001"',
            "aws_s3vectors_index.i.index_arn",
        ),
    ],
)
def test_part_of_a_bucket_that_is_not_known(tmp_path, named, resource):
    text = store("aws_s3vectors_vector_bucket") + INDEX % named
    graph = source(
        tmp_path, text + grant(resource, "s3vectors:QueryVectors", quote=False)
    )

    assert grants(graph) == []
    assert gaps(graph) == [(UNRESOLVED, "data")]


# The policies on them.


@pytest.mark.parametrize(
    "name, reached",
    [
        ("AdministratorAccess", True),
        ("PowerUserAccess", True),
        ("AmazonS3FullAccess", False),
    ],
)
def test_managed_policy_that_reaches_every_service(tmp_path, name, reached):
    graph = source(
        tmp_path,
        "".join(store(kind) for kind in STORES)
        + 'resource "aws_iam_role" "app" {\n  name = "app"\n'
        + '  assume_role_policy = "{}"\n}\n'
        + 'resource "aws_iam_role_policy_attachment" "a" {\n'
        + "  role = aws_iam_role.app.name\n"
        + f'  policy_arn = "arn:aws:iam::aws:policy/{name}"\n}}\n',
    )

    found = {
        (edge.to_node, edge.type.value)
        for edge in graph.edges
        if edge.to_node.startswith("datastore:")
    }
    expected = {
        (f"datastore:{kind}:x", access)
        for kind in STORES
        for access in ("reads", "writes")
    }
    assert found == (expected if reached else set())


def test_new_grant_scores_like_one_on_a_bucket(tmp_path):
    text = store("aws_dsql_cluster")
    base = source(tmp_path / "a", text)
    head = source(
        tmp_path / "b", text + grant("${aws_dsql_cluster.x.arn}", "dsql:DbConnect")
    )
    risk = assess_diff_risk(compute_diff(base, head), head)
    scores = {item["id"]: item["score"] for item in risk["findings"]}

    assert scores[f"{POLICY}->datastore:aws_dsql_cluster:x:writes"] == 6


# Plan mode.


def plan(tmp_path, *resources):
    """Each resource as its type, its label, its values, and what is unknown."""
    path = tmp_path / "plan.json"
    path.write_text(
        json.dumps(
            {
                "format_version": "1.2",
                "complete": True,
                "planned_values": {
                    "root_module": {
                        "resources": [
                            {
                                "address": f"{kind}.{label}",
                                "mode": "managed",
                                "type": kind,
                                "name": label,
                                "values": values,
                            }
                            for kind, label, values, _ in resources
                        ]
                    }
                },
                "resource_changes": [
                    {
                        "address": f"{kind}.{label}",
                        "change": {
                            "actions": ["create"],
                            "after_unknown": {key: True for key in unknown},
                        },
                    }
                    for kind, label, _, unknown in resources
                ],
            }
        ),
        encoding="utf-8",
    )
    return parse_terraform_plan(path)


def planned_grant(resource, action):
    statement = {"Effect": "Allow", "Action": action, "Resource": resource}
    return (
        "aws_iam_policy",
        "data",
        {"name": "data", "policy": json.dumps({"Statement": [statement]})},
        (),
    )


@pytest.mark.parametrize("kind", NAMED)
def test_plan_relates_each_type_by_its_name(tmp_path, kind):
    arguments, arn, reads, _ = STORES[kind]
    graph = plan(
        tmp_path,
        (kind, "x", arguments, (ARN.get(kind, "arn"),)),
        planned_grant(arn, reads),
    )

    assert grants(graph) == of(kind, "reads")
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


def test_plan_relates_a_cluster_that_exists_by_its_identifier(tmp_path):
    arn = STORES["aws_dsql_cluster"][1]
    exists = plan(
        tmp_path,
        ("aws_dsql_cluster", "x", {"identifier": "abc", "arn": arn}, ()),
        planned_grant(arn, "dsql:DbConnect"),
    )
    new = plan(
        tmp_path,
        ("aws_dsql_cluster", "x", {}, ("identifier", "arn")),
        planned_grant("arn:aws:dsql:*:*:cluster/*", "dsql:DbConnect"),
    )

    assert grants(exists) == of("aws_dsql_cluster", "reads", "writes")
    assert grants(new) == of("aws_dsql_cluster", "reads", "writes")
    assert gaps(exists) == gaps(new) == []
