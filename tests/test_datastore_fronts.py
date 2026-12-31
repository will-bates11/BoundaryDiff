"""Proxies and endpoints, and the datastore that is behind each."""

import json

import pytest

from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan

BEHIND = "Datastore is behind this proxy or endpoint"
UNRESOLVED = "terraform.datastore_behind_unresolved"
PROXY = "datastore:aws_db_proxy:p"
INSTANCE = "datastore:aws_db_instance:ledger"
CLUSTER = "datastore:aws_rds_cluster:main"

STORES = """
resource "aws_db_instance" "ledger" {
  identifier = "ledger-db"
}
resource "aws_rds_cluster" "main" {
  cluster_identifier = "main-db"
  engine             = "aurora-postgresql"
}
"""
FRONT = """
resource "aws_db_proxy" "p" {
  name = "front"
}
"""


def target(proxy="aws_db_proxy.p.name", database="", label="t"):
    return (
        f'resource "aws_db_proxy_target" "{label}" {{\n'
        f'  db_proxy_name     = {proxy}\n  target_group_name = "default"\n'
        f"  {database}\n}}\n"
    )


def scan(tmp_path, text):
    (tmp_path / "main.tf").write_text(text, encoding="utf-8")
    return parse_terraform_files(str(tmp_path))


def behind(graph):
    return sorted(
        (edge.from_node, edge.to_node, edge.type.value)
        for edge in graph.edges
        if edge.reason == BEHIND
    )


def gaps(graph):
    return [gap.resource for gap in graph.coverage.gaps if gap.code == UNRESOLVED]


@pytest.mark.parametrize(
    "database,node",
    [
        ("db_instance_identifier = aws_db_instance.ledger.identifier", INSTANCE),
        ("db_instance_identifier = aws_db_instance.ledger.id", INSTANCE),
        ('db_instance_identifier = "ledger-db"', INSTANCE),
        ("db_cluster_identifier = aws_rds_cluster.main.id", CLUSTER),
        ("db_cluster_identifier = local.name", CLUSTER),
    ],
)
@pytest.mark.parametrize("proxy", ["aws_db_proxy.p.name", '"front"'])
def test_proxy_is_related_to_its_target(tmp_path, proxy, database, node):
    text = STORES + FRONT + 'locals {\n  name = "main-db"\n}\n'
    graph = scan(tmp_path, text + target(proxy, database))

    assert behind(graph) == [(PROXY, node, "calls")]
    assert gaps(graph) == []
    (edge,) = [edge for edge in graph.edges if edge.reason == BEHIND]
    assert [item.resource_name for item in edge.evidence] == ["t"]


@pytest.mark.parametrize(
    "written",
    [
        target(database='db_instance_identifier = "elsewhere"'),
        target(database="db_instance_identifier = var.db"),
        target(database="db_instance_identifier = aws_rds_cluster.main.id"),
        target(database=""),
        target(database="db_instance_identifier = [aws_db_instance.ledger.id]"),
        target(
            database="db_instance_identifier = aws_db_instance.ledger.id\n"
            "  db_cluster_identifier = aws_rds_cluster.main.id"
        ),
        target('"other"', "db_instance_identifier = aws_db_instance.ledger.id"),
    ],
)
def test_target_that_does_not_resolve_is_a_gap(tmp_path, written):
    graph = scan(tmp_path, STORES + FRONT + written)

    assert behind(graph) == []
    assert "aws_db_proxy_target.t" in gaps(graph) or "t" in gaps(graph)


def test_argument_that_is_empty_names_nothing(tmp_path):
    database = (
        "db_instance_identifier = aws_db_instance.ledger.id\n"
        '  db_cluster_identifier = ""'
    )
    graph = scan(tmp_path, STORES + FRONT + target(database=database))

    assert behind(graph) == [(PROXY, INSTANCE, "calls")]


def test_two_databases_of_a_name_are_a_gap(tmp_path):
    twin = 'resource "aws_db_instance" "twin" {\n  identifier = "ledger-db"\n}\n'
    graph = scan(
        tmp_path,
        STORES + FRONT + twin + target(database='db_instance_identifier = "ledger-db"'),
    )

    assert behind(graph) == []
    assert gaps(graph) == ["t"]


def test_proxy_without_a_target_is_a_gap(tmp_path):
    graph = scan(tmp_path, STORES + FRONT)

    assert behind(graph) == []
    assert gaps(graph) == ["p"]


ENDPOINTS = """
resource "aws_db_proxy_endpoint" "ro" {
  db_proxy_name = aws_db_proxy.p.name
}
resource "aws_redshift_cluster" "dw" {
  cluster_identifier = "dw-main"
}
resource "aws_redshift_endpoint_access" "dw" {
  cluster_identifier = aws_redshift_cluster.dw.cluster_identifier
}
resource "aws_redshiftserverless_workgroup" "wg" {
  workgroup_name = "wg"
}
resource "aws_redshiftserverless_endpoint_access" "wg" {
  workgroup_name = "wg"
}
"""


def test_endpoints_are_related_to_what_is_behind_them(tmp_path):
    graph = scan(tmp_path, FRONT + ENDPOINTS)

    assert behind(graph) == [
        ("datastore:aws_db_proxy_endpoint:ro", PROXY, "calls"),
        (
            "datastore:aws_redshift_endpoint_access:dw",
            "datastore:aws_redshift_cluster:dw",
            "calls",
        ),
        (
            "datastore:aws_redshiftserverless_endpoint_access:wg",
            "datastore:aws_redshiftserverless_workgroup:wg",
            "calls",
        ),
    ]


def test_endpoint_of_something_else_is_a_gap(tmp_path):
    graph = scan(
        tmp_path,
        'resource "aws_redshift_endpoint_access" "x" {\n'
        '  cluster_identifier = "gone"\n}\n',
    )

    assert behind(graph) == []
    assert gaps(graph) == ["x"]


# A plan.


def planned(kind, name, values, unknown=None, references=None):
    return {
        "kind": kind,
        "name": name,
        "values": values,
        "unknown": unknown or {},
        "references": references or {},
    }


def plan(tmp_path, *resources):
    path = tmp_path / "plan.json"
    path.write_text(
        json.dumps(
            {
                "format_version": "1.2",
                "planned_values": {
                    "root_module": {
                        "resources": [
                            {
                                "address": f"{item['kind']}.{item['name']}",
                                "mode": "managed",
                                "type": item["kind"],
                                "name": item["name"],
                                "values": item["values"],
                            }
                            for item in resources
                        ]
                    }
                },
                "resource_changes": [
                    {
                        "address": f"{item['kind']}.{item['name']}",
                        "change": {
                            "actions": ["create"],
                            "after_unknown": item["unknown"],
                            "after_sensitive": {},
                        },
                    }
                    for item in resources
                ],
                "configuration": {
                    "root_module": {
                        "resources": [
                            {
                                "address": f"{item['kind']}.{item['name']}",
                                "mode": "managed",
                                "type": item["kind"],
                                "name": item["name"],
                                "expressions": {
                                    key: {"references": value}
                                    for key, value in item["references"].items()
                                },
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


DATABASE = planned("aws_db_instance", "ledger", {"identifier": "ledger-db"})
FRONTED = planned("aws_db_proxy", "p", {"name": "front"})


def test_planned_target_is_found_by_name(tmp_path):
    graph = plan(
        tmp_path,
        DATABASE,
        FRONTED,
        planned(
            "aws_db_proxy_target",
            "t",
            {"db_proxy_name": "front", "db_instance_identifier": "ledger-db"},
        ),
    )

    assert behind(graph) == [(PROXY, INSTANCE, "calls")]
    assert gaps(graph) == []


def test_planned_target_is_found_by_reference(tmp_path):
    graph = plan(
        tmp_path,
        planned(
            "aws_rds_cluster", "main", {}, {"id": True, "cluster_identifier": True}
        ),
        FRONTED,
        planned(
            "aws_db_proxy_target",
            "t",
            {"db_proxy_name": "front"},
            {"db_cluster_identifier": True},
            {
                "db_cluster_identifier": [
                    "aws_rds_cluster.main.id",
                    "aws_rds_cluster.main",
                ]
            },
        ),
    )

    assert behind(graph) == [(PROXY, CLUSTER, "calls")]


@pytest.mark.parametrize("unknown", [{}, {"db_instance_identifier": True}])
def test_planned_target_that_is_not_known_is_a_gap(tmp_path, unknown):
    graph = plan(
        tmp_path,
        DATABASE,
        FRONTED,
        planned("aws_db_proxy_target", "t", {"db_proxy_name": "front"}, unknown),
    )

    assert behind(graph) == []
    assert gaps(graph) == ["aws_db_proxy_target.t"]


@pytest.mark.parametrize("named", ["ledger-db", ["ledger-db"]])
def test_planned_name_that_is_not_of_one_database_is_a_gap(tmp_path, named):
    graph = plan(
        tmp_path,
        DATABASE,
        planned("aws_db_instance", "twin", {"identifier": "ledger-db"}),
        FRONTED,
        planned(
            "aws_db_proxy_target",
            "t",
            {"db_proxy_name": "front", "db_instance_identifier": named},
        ),
    )

    assert behind(graph) == []
    assert gaps(graph) == ["aws_db_proxy_target.t"]


def test_planned_proxy_without_a_target_and_endpoint(tmp_path):
    graph = plan(
        tmp_path,
        FRONTED,
        planned("aws_db_proxy_endpoint", "ro", {"db_proxy_name": "front"}),
    )

    assert behind(graph) == [("datastore:aws_db_proxy_endpoint:ro", PROXY, "calls")]
    assert gaps(graph) == ["aws_db_proxy.p"]
