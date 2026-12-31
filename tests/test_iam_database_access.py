"""IAM statements that let a principal connect to a database."""

import json

import pytest
from test_datastore_fronts import plan, planned

from boundarydiff.parsers.iam_databases import Database, Databases, policy_grants
from boundarydiff.parsers.iam_datastores import TOO_MANY, Declarations
from boundarydiff.parsers.terraform import parse_terraform_files

POLICY = "boundary:iam_policy:p"
INSTANCE = "datastore:aws_db_instance:ledger"
CLUSTER = "datastore:aws_rds_cluster:main"
PROXY = "datastore:aws_db_proxy:p"
UNRESOLVED = "terraform.datastore_grant_unresolved"
CONNECT = "rds-db:connect"
DATA = "rds-data:ExecuteStatement"
STORES = """
resource "aws_db_instance" "ledger" {
  identifier = "ledger-db"
}
resource "aws_rds_cluster" "main" {
  cluster_identifier = "main-db"
}
resource "aws_db_proxy" "p" {
  name = "front"
}
"""


def scan(tmp_path, action, resource, stores=STORES, **more):
    statement = {"Effect": "Allow", "Action": action, "Resource": resource} | more
    text = json.dumps({"Statement": [statement]})
    (tmp_path / "main.tf").write_text(
        stores + 'resource "aws_iam_policy" "p" {\n'
        f"  policy = <<EOT\n{text}\nEOT\n}}\n",
        encoding="utf-8",
    )
    return parse_terraform_files(str(tmp_path))


def reached(graph):
    found = {}
    for edge in graph.edges:
        if edge.from_node == POLICY:
            found.setdefault(edge.to_node, set()).add(edge.type.value)
    return found


def problems(graph):
    return [gap.message for gap in graph.coverage.gaps if gap.code == UNRESOLVED]


BOTH = {"reads", "writes"}
RDS = "arn:aws:rds:eu-west-1:111122223333:cluster:"
DBUSER = "arn:aws:rds-db:eu-west-1:111122223333:dbuser:"


@pytest.mark.parametrize(
    "action,resource,nodes",
    [
        (CONNECT, "*", {INSTANCE, CLUSTER, PROXY}),
        ("rds-db:*", DBUSER + "*/app", {INSTANCE, CLUSTER, PROXY}),
        (CONNECT, DBUSER + "cluster-*/app", {CLUSTER}),
        (CONNECT, DBUSER + "db-*/app", {INSTANCE}),
        (CONNECT, DBUSER + "${aws_db_instance.ledger.resource_id}/app", {INSTANCE}),
        (
            CONNECT,
            "arn:aws:rds-db:${var.region}:${local.account}:dbuser:"
            "${aws_rds_cluster.main.cluster_resource_id}/*",
            {CLUSTER},
        ),
        ("rds*:*", "*", {INSTANCE, CLUSTER, PROXY}),
        ([CONNECT, "*"], "*", {INSTANCE, CLUSTER, PROXY}),
        (CONNECT, "arn:aws:rds-db:*:*:*", {INSTANCE, CLUSTER, PROXY}),
        ("*", "${aws_rds_cluster.main.arn}", {CLUSTER}),
        (DATA, "arn:aws:rds:*:*:*", {CLUSTER}),
        (DATA, RDS + "main-d?", {CLUSTER}),
        (DATA, "*", {CLUSTER}),
        (DATA, RDS + "main-db", {CLUSTER}),
        (DATA, RDS + "main-*", {CLUSTER}),
        (DATA, "${aws_rds_cluster.main.arn}", {CLUSTER}),
        (DATA, RDS + "${aws_rds_cluster.main.id}", {CLUSTER}),
        (["rds-data:*", "logs:x"], RDS + "*", {CLUSTER}),
    ],
)
def test_policy_is_related_to_the_databases_it_reaches(
    tmp_path, action, resource, nodes
):
    graph = scan(tmp_path, action, resource)

    assert reached(graph) == {node: BOTH for node in nodes}
    assert problems(graph) == []


@pytest.mark.parametrize(
    "action,resource",
    [
        (DATA, RDS + "elsewhere"),
        (CONNECT, DBUSER + "cluster-ABCDEFGHIJKL/app"),
        (CONNECT, DBUSER + "db-ABCDEFGHIJKL/app"),
        (CONNECT, DBUSER + "prx-ABCDEFGHIJKL/app"),
        (CONNECT, DBUSER + "${var.id}/app"),
        (CONNECT, DBUSER + "cluster-AB*/app"),
        (CONNECT, "${var.arn}"),
        (CONNECT, DBUSER + "${aws_db_proxy.p.arn}/app"),
        (CONNECT, "arn:*"),
        (CONNECT, "arn:aws:rds-db:*"),
        (DATA, "arn:aws:rds:eu-west-1:111122223333:${var.cluster}"),
        (DATA, "arn:aws:${var.service}:eu-west-1:111122223333:cluster:main-db"),
        ("*", RDS + "elsewhere"),
        (DATA, "${aws_rds_cluster.other.arn}"),
    ],
)
def test_resource_that_cannot_be_matched_is_a_gap(tmp_path, action, resource):
    graph = scan(tmp_path, action, resource)

    assert reached(graph) == {}
    assert problems(graph)
    assert all(node.id != "datastore:aws_rds_cluster:elsewhere" for node in graph.nodes)


@pytest.mark.parametrize(
    "action,resource",
    [
        # What an administrator may do is in the privilege flags.
        ("*", "*"),
        ("*", "arn:aws:*:*:*:*"),
        ("rds:DescribeDBClusters", "*"),
        ("rds-data:CommitTransaction", "*"),
        (DATA, RDS + "main-d??"),
        # A character that stands for a reference inside the scan alone.
        (DATA, RDS + f"\x01{CLUSTER}\x01"),
        # Not an ARN, so it names nothing.
        (CONNECT, "${aws_db_instance.ledger.resource_id}"),
        (DATA, "${aws_s3_bucket.b.arn}"),
        (DATA, "${aws_db_instance.ledger.arn}"),
        ("s3:GetObject", "${aws_rds_cluster.main.arn}"),
        (CONNECT, RDS + "main-db"),
        (DATA, DBUSER + "db-ABC/app"),
        (DATA, "arn:aws:rds:eu-west-1:111122223333:db:ledger-db"),
    ],
)
def test_statement_that_lets_nobody_connect_is_not_related(tmp_path, action, resource):
    graph = scan(tmp_path, action, resource)

    assert reached(graph) == {}
    assert problems(graph) == []


def test_everything_but_some_actions_is_not_related(tmp_path):
    graph = scan(tmp_path, None, "*", NotAction="iam:*")

    assert reached(graph) == {}


@pytest.mark.parametrize(
    "left_out,nodes",
    [("iam:*", {CLUSTER}), ("rds-data:*", set()), ("rds-data:Begin*", {CLUSTER})],
)
def test_everything_but_some_actions_on_a_named_cluster(tmp_path, left_out, nodes):
    resource = "${aws_rds_cluster.main.arn}"
    graph = scan(tmp_path, None, resource, NotAction=left_out)

    assert set(reached(graph)) == nodes


@pytest.mark.parametrize(
    "action,left_out,nodes",
    [
        (DATA, RDS + "main-db", set()),
        (DATA, RDS + "elsewhere", {CLUSTER}),
        (DATA, RDS + "${var.name}", set()),
        (CONNECT, DBUSER + "db-*", {CLUSTER, PROXY}),
        (CONNECT, "arn:aws:s3:::x", {INSTANCE, CLUSTER, PROXY}),
        ("*", RDS + "elsewhere", set()),
    ],
)
def test_everything_but_some_databases(tmp_path, action, left_out, nodes):
    statement = {"Effect": "Allow", "Action": action, "NotResource": left_out}
    text = json.dumps({"Statement": [statement]})
    (tmp_path / "main.tf").write_text(
        STORES
        + f'resource "aws_iam_policy" "p" {{\n  policy = <<EOT\n{text}\nEOT\n}}\n',
        encoding="utf-8",
    )
    graph = parse_terraform_files(str(tmp_path))

    assert set(reached(graph)) == nodes


def test_deny_relates_nothing(tmp_path):
    graph = scan(tmp_path, CONNECT, "*", Effect="Deny")

    assert reached(graph) == {}


def test_plan_reads_a_reference_by_address():
    statement = {
        "Effect": "Allow",
        "Action": CONNECT,
        "Resource": DBUSER
        + '${module.m["a/b"].aws_db_instance.ledger.resource_id}/app',
    }
    found = policy_grants(
        [statement],
        Declarations([], by_address=True),
        Databases(
            [
                Database(
                    'datastore:aws_db_instance:module.m["a/b"].aws_db_instance.ledger',
                    "aws_db_instance",
                    'module.m["a/b"].aws_db_instance.ledger',
                )
            ],
            by_address=True,
        ),
    )

    assert list(found.targets) == [
        'datastore:aws_db_instance:module.m["a/b"].aws_db_instance.ledger'
    ]
    assert found.problems == []


def test_matching_is_limited():
    databases = Databases(
        Database(
            f"datastore:aws_rds_cluster:c{n}", "aws_rds_cluster", f"c{n}", "a" * 60
        )
        for n in range(50)
    )
    declared = Declarations([])
    declared.steps = 1000
    statement = {"Effect": "Allow", "Action": DATA, "Resource": RDS + "*a*a*a*b"}
    found = policy_grants([statement], declared, databases)

    assert found.problems == [TOO_MANY]


def test_cluster_without_a_written_name_is_a_gap(tmp_path):
    stores = 'resource "aws_rds_cluster" "main" {\n  cluster_identifier = var.n\n}\n'
    graph = scan(tmp_path, DATA, RDS + "main-*", stores)

    assert reached(graph) == {}
    assert problems(graph) == [
        "IAM policy grant is unresolved: a Resource with a wildcard may name a "
        "database cluster whose name is not written out"
    ]


def test_plan_knows_the_id_of_a_database_that_exists(tmp_path):
    statement = {
        "Effect": "Allow",
        "Action": CONNECT,
        "Resource": [DBUSER + "db-ABC/app", DBUSER + "cluster-DEF/app"],
    }
    graph = plan(
        tmp_path,
        planned(
            "aws_db_instance", "ledger", {"identifier": "x", "resource_id": "db-ABC"}
        ),
        planned("aws_rds_cluster", "main", {"cluster_resource_id": "cluster-DEF"}),
        planned("aws_db_instance", "other", {"resource_id": "db-GHI"}),
        planned(
            "aws_iam_policy",
            "p",
            {"name": "p", "policy": json.dumps({"Statement": [statement]})},
        ),
    )

    assert reached(graph) == {INSTANCE: BOTH, CLUSTER: BOTH}
    assert problems(graph) == []


@pytest.mark.parametrize(
    "stated,nodes,known",
    [
        ("arn:aws:rds:eu-west-1:111122223333:db-proxy:prx-ABC", {PROXY}, True),
        ("arn:aws:rds:eu-west-1:111122223333:db-proxy:prx-XYZ", set(), False),
        ("something", set(), False),
    ],
)
def test_plan_reads_the_id_of_a_proxy_from_its_arn(tmp_path, stated, nodes, known):
    statement = {
        "Effect": "Allow",
        "Action": CONNECT,
        "Resource": [DBUSER + "prx-ABC/app", DBUSER + "prx-Q*/app"],
    }
    graph = plan(
        tmp_path,
        planned("aws_db_proxy", "p", {"name": "front", "arn": stated}),
        planned(
            "aws_iam_policy",
            "p",
            {"name": "p", "policy": json.dumps({"Statement": [statement]})},
        ),
    )

    assert set(reached(graph)) == nodes
    unknown = "with a wildcard may name a database whose resource ID is not known"
    assert (problems(graph) == []) is known
    assert any(unknown in text for text in problems(graph)) is (stated == "something")


@pytest.mark.parametrize(
    "resource,cause",
    [
        ("${aws_rds_cluster.other.arn}", "refers to a datastore that is not declared"),
        (RDS + "${var.name}", "is not written out"),
        (RDS + "elsewhere", "names a database that cannot be matched"),
    ],
)
def test_gap_says_why(tmp_path, resource, cause):
    (message,) = problems(scan(tmp_path, DATA, resource))

    assert cause in message


def test_plan_relates_the_data_api_by_the_name_of_the_cluster(tmp_path):
    statement = {"Effect": "Allow", "Action": DATA, "Resource": RDS + "main-db"}
    graph = plan(
        tmp_path,
        planned("aws_rds_cluster", "main", {"cluster_identifier": "main-db"}),
        planned(
            "aws_iam_policy",
            "p",
            {"name": "p", "policy": json.dumps({"Statement": [statement]})},
        ),
    )

    assert reached(graph) == {CLUSTER: BOTH}
