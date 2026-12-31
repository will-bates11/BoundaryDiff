"""Terraform datastores, the security groups around them, and public access.

A datastore that is reached over the network is a datastore node. A security
group that it is in is the boundary around it, so a rule into the group is a
path to the datastore.
"""

import json
import textwrap

import pytest

from boundarydiff.diff.diff import Diff, compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import (
    BoundaryGraph,
    Edge,
    EdgeType,
    ExposureState,
    Node,
    NodeType,
)
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan
from boundarydiff.policy.policy import check_policy

# Type -> the argument that lists its security groups, if it has one.
GROUPS = {
    "aws_db_instance": "vpc_security_group_ids",
    "aws_rds_cluster": "vpc_security_group_ids",
    "aws_rds_cluster_instance": None,
    "aws_redshift_cluster": "vpc_security_group_ids",
    "aws_elasticache_cluster": "security_group_ids",
    "aws_elasticache_replication_group": "security_group_ids",
    "aws_docdb_cluster": "vpc_security_group_ids",
    "aws_docdb_cluster_instance": None,
    "aws_neptune_cluster": "vpc_security_group_ids",
    "aws_neptune_cluster_instance": None,
    "aws_memorydb_cluster": "security_group_ids",
    "aws_elasticache_serverless_cache": "security_group_ids",
    "aws_docdbelastic_cluster": "vpc_security_group_ids",
    "aws_dax_cluster": "security_group_ids",
    "aws_redshiftserverless_workgroup": "security_group_ids",
    "aws_timestreaminfluxdb_db_instance": "vpc_security_group_ids",
    "aws_timestreaminfluxdb_db_cluster": "vpc_security_group_ids",
    "aws_mq_broker": "security_groups",
    "aws_rds_shard_group": None,
    "aws_lightsail_database": None,
    # A file system holds data like a database.
    "aws_efs_mount_target": "security_groups",
    "aws_fsx_file_cache": "security_group_ids",
    "aws_fsx_lustre_file_system": "security_group_ids",
    "aws_fsx_ontap_file_system": "security_group_ids",
    "aws_fsx_openzfs_file_system": "security_group_ids",
    "aws_fsx_windows_file_system": "security_group_ids",
    "aws_s3files_mount_target": "security_groups",
    # What stands in front of a datastore is a way to its data.
    "aws_db_proxy": "vpc_security_group_ids",
    "aws_db_proxy_endpoint": "vpc_security_group_ids",
    "aws_redshift_endpoint_access": "vpc_security_group_ids",
    "aws_redshiftserverless_endpoint_access": "vpc_security_group_ids",
    "aws_neptunegraph_private_graph_endpoint": "vpc_security_group_ids",
    "aws_opensearchserverless_vpc_endpoint": "security_group_ids",
    "aws_msk_vpc_connection": "security_groups",
}
WITH_GROUPS = sorted(kind for kind, argument in GROUPS.items() if argument)
# Types whose default a plan does not show: an unset argument is null or
# unknown in it.
DEFAULT_NOT_PLANNED = [
    "aws_rds_cluster_instance",
    "aws_redshiftserverless_workgroup",
    "aws_timestreaminfluxdb_db_cluster",
    "aws_timestreaminfluxdb_db_instance",
]
# Types whose public access is an argument that defaults to false.
PRIVATE_BY_DEFAULT = [
    "aws_db_instance",
    "aws_lightsail_database",
    "aws_mq_broker",
    "aws_neptune_cluster_instance",
    *DEFAULT_NOT_PLANNED,
]
PUBLIC_ARGUMENT = [
    *PRIVATE_BY_DEFAULT,
    "aws_rds_cluster",
    "aws_rds_shard_group",
    "aws_redshift_cluster",
]
IN_GROUP = "Datastore is in security group"
NO_GROUP = "terraform.datastore_security_group_default"
LEDGER = "datastore:aws_db_instance:ledger"

GROUP_RULE = """
    ingress {
      from_port       = 5432
      to_port         = 5432
      protocol        = "tcp"
      security_groups = [aws_security_group.app.id]
    }
"""
REPRODUCTION = """
resource "aws_security_group" "app" {{
  name = "app"
}}

resource "aws_security_group" "ledger" {{
  name = "ledger"
{rule}}}

resource "aws_db_instance" "ledger" {{
  identifier             = "ledger"
  engine                 = "postgres"
  instance_class         = "db.t3.micro"
{arguments}}}
"""
ATTACHED = "  vpc_security_group_ids = [aws_security_group.ledger.id]\n"


def _source(tmp_path, text, name="main.tf"):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(textwrap.dedent(text).encode("utf-8"))
    return parse_terraform_files(str(tmp_path))


def _reproduction(tmp_path, arguments=ATTACHED, rule=""):
    return _source(tmp_path, REPRODUCTION.format(arguments=arguments, rule=rule))


def _datastore(tmp_path, kind, body=""):
    return _source(tmp_path, f'resource "{kind}" "x" {{\n{body}}}\n')


def _gaps(graph):
    """Coverage gaps, but for that of a datastore that names no security group.

    Most datastores here name none, because the test is about something else.
    tests/test_terraform_datastore_types.py covers that gap for every type.
    """
    return [(gap.code, gap.resource) for gap in _listed(graph)]


def _listed(graph):
    # What is behind a proxy or an endpoint is in test_datastore_fronts.py.
    left_out = (NO_GROUP, "terraform.datastore_behind_unresolved")
    return [gap for gap in graph.coverage.gaps if gap.code not in left_out]


def _types(graph):
    return {node.id: node.type for node in graph.nodes}


def _edges(graph):
    return sorted(
        (
            edge.from_node,
            edge.to_node,
            edge.type.value,
            edge.exposure.state.value if edge.exposure else None,
            edge.reason,
        )
        for edge in graph.edges
    )


def _public_access(graph, node_id):
    """Exposure state of the relationship from the internet, if there is one."""
    edges = [edge for edge in graph.edges if edge.exposure is not None]
    assert len(edges) <= 1
    if not edges:
        assert "endpoint:public" not in _types(graph)
        return None
    (edge,) = edges
    assert (edge.from_node, edge.to_node) == ("endpoint:public", node_id)
    assert edge.type == EdgeType.CROSSES_BOUNDARY
    assert _types(graph)["endpoint:public"] == NodeType.ENDPOINT
    return edge.exposure.state


# Source mode.


def test_reproduction_types_the_database_and_relates_it_to_its_group(tmp_path):
    graph = _reproduction(tmp_path, rule=GROUP_RULE)

    assert _types(graph) == {
        "boundary:app": NodeType.BOUNDARY,
        "boundary:ledger": NodeType.BOUNDARY,
        LEDGER: NodeType.DATASTORE,
    }
    assert _edges(graph) == [
        (
            "boundary:app",
            "boundary:ledger",
            "crosses_boundary",
            None,
            "Ingress rule ports 5432-5432 protocol tcp",
        ),
        ("boundary:ledger", LEDGER, "crosses_boundary", None, IN_GROUP),
    ]
    assert _gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0
    (node,) = [node for node in graph.nodes if node.id == LEDGER]
    assert node.name == "ledger"
    assert [(item.file, item.resource_name) for item in node.evidence] == [
        ("main.tf", "ledger")
    ]


@pytest.mark.parametrize("kind", sorted(GROUPS))
def test_each_datastore_type_is_a_datastore_node(tmp_path, kind):
    graph = _datastore(tmp_path, kind, "  publicly_accessible = false\n")

    assert _types(graph) == {f"datastore:{kind}:x": NodeType.DATASTORE}
    assert _edges(graph) == []
    assert _gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


@pytest.mark.parametrize(
    "kind",
    [
        "aws_sqs_queue",
        "aws_efs_file_system",
        "aws_db_subnet_group",
    ],
)
def test_other_types_are_not_datastore_nodes(tmp_path, kind):
    graph = _datastore(tmp_path, kind)

    assert _types(graph) == {}
    assert graph.coverage.unmodeled_resources == 1


def test_datastore_in_a_subdirectory_keeps_its_directory_in_the_id(tmp_path):
    graph = _source(
        tmp_path,
        REPRODUCTION.format(arguments=ATTACHED, rule=""),
        name="prod/main.tf",
    )

    assert "datastore:aws_db_instance:prod/ledger" in _types(graph)
    assert (
        "boundary:prod/ledger",
        "datastore:aws_db_instance:prod/ledger",
        "crosses_boundary",
        None,
        IN_GROUP,
    ) in _edges(graph)


@pytest.mark.parametrize("kind", WITH_GROUPS)
def test_datastore_is_related_to_each_of_its_security_groups(tmp_path, kind):
    graph = _source(
        tmp_path,
        f"""
        resource "aws_security_group" "a" {{}}
        resource "aws_security_group" "b" {{}}
        resource "{kind}" "x" {{
          publicly_accessible = false
          {GROUPS[kind]} = [
            aws_security_group.a.id,
            aws_security_group.b.id,
            aws_security_group.a.id,
          ]
        }}
        """,
    )

    assert _edges(graph) == [
        (f"boundary:{name}", f"datastore:{kind}:x", "crosses_boundary", None, IN_GROUP)
        for name in ("a", "b")
    ]
    assert _gaps(graph) == []


@pytest.mark.parametrize(
    ("kind", "argument"),
    [
        ("aws_db_instance", "security_group_ids"),
        ("aws_elasticache_cluster", "vpc_security_group_ids"),
        ("aws_rds_cluster_instance", "vpc_security_group_ids"),
        ("aws_docdb_cluster_instance", "vpc_security_group_ids"),
        ("aws_neptune_cluster_instance", "vpc_security_group_ids"),
        ("aws_docdb_cluster", "security_group_ids"),
        ("aws_memorydb_cluster", "vpc_security_group_ids"),
        ("aws_elasticache_serverless_cache", "vpc_security_group_ids"),
        ("aws_docdbelastic_cluster", "security_group_ids"),
        ("aws_mq_broker", "security_group_ids"),
        ("aws_timestreaminfluxdb_db_instance", "security_group_ids"),
    ],
)
def test_argument_of_another_type_is_not_read(tmp_path, kind, argument):
    graph = _source(
        tmp_path,
        f"""
        resource "aws_security_group" "a" {{}}
        resource "{kind}" "x" {{
          {argument} = [aws_security_group.a.id]
        }}
        """,
    )

    assert _edges(graph) == []
    assert _gaps(graph) == []


@pytest.mark.parametrize(
    "groups",
    [
        '["sg-0123456789abcdef0"]',
        "[var.group]",
        "var.groups",
        "[data.aws_security_group.shared.id]",
        "[module.network.group_id]",
        "concat([aws_security_group.a.id], var.more)",
        "[aws_iam_role.a.id]",
        "[aws_security_group.missing.id]",
        '["${aws_security_group.a.id}-x"]',
        "[true ? aws_security_group.a.id : var.other]",
    ],
)
def test_security_group_that_does_not_resolve_is_a_coverage_gap(tmp_path, groups):
    graph = _source(
        tmp_path,
        f"""
        resource "aws_security_group" "a" {{}}
        resource "aws_iam_role" "a" {{
          assume_role_policy = jsonencode({{Version = "2012-10-17", Statement = []}})
        }}
        resource "aws_db_instance" "x" {{
          vpc_security_group_ids = {groups}
        }}
        """,
    )

    assert [edge for edge in _edges(graph) if edge[4] == IN_GROUP] == []
    assert ("terraform.datastore_security_group_unresolved", "x") in _gaps(graph)
    (gap,) = [gap for gap in graph.coverage.gaps if gap.resource == "x"]
    assert gap.file == "main.tf"
    assert gap.message == (
        "A security group of this datastore is not declared in the scanned "
        "source, so rules into it are not related to the datastore"
    )


def test_resolved_groups_are_related_beside_one_that_is_not(tmp_path):
    graph = _source(
        tmp_path,
        """
        resource "aws_security_group" "a" {}
        resource "aws_db_instance" "x" {
          vpc_security_group_ids = [aws_security_group.a.id, var.other, var.third]
        }
        """,
    )

    assert _edges(graph) == [
        (
            "boundary:a",
            "datastore:aws_db_instance:x",
            "crosses_boundary",
            None,
            IN_GROUP,
        )
    ]
    assert _gaps(graph) == [("terraform.datastore_security_group_unresolved", "x")]


@pytest.mark.parametrize("groups", ["[]", "null"])
def test_datastore_without_security_groups_is_in_the_default_group(tmp_path, groups):
    graph = _datastore(
        tmp_path, "aws_db_instance", f"  vpc_security_group_ids = {groups}\n"
    )

    assert _edges(graph) == []
    assert [(gap.code, gap.resource) for gap in graph.coverage.gaps] == [
        (NO_GROUP, "x")
    ]


def test_security_groups_given_by_name_are_a_coverage_gap(tmp_path):
    graph = _datastore(
        tmp_path,
        "aws_elasticache_replication_group",
        '  security_group_names = ["cache"]\n',
    )

    assert _edges(graph) == []
    assert _gaps(graph) == [("terraform.datastore_security_group_unresolved", "x")]


@pytest.mark.parametrize(
    "kind", ["aws_db_instance", "aws_rds_cluster", "aws_elasticache_cluster"]
)
def test_group_names_are_not_an_argument_of_other_types(tmp_path, kind):
    graph = _datastore(
        tmp_path,
        kind,
        '  engine = "aurora-mysql"\n  security_group_names = ["cache"]\n',
    )

    assert _edges(graph) == []
    assert _gaps(graph) == []


def test_groups_given_by_id_are_related_beside_groups_given_by_name(tmp_path):
    graph = _source(
        tmp_path,
        """
        resource "aws_security_group" "a" {}
        resource "aws_elasticache_replication_group" "x" {
          security_group_ids   = [aws_security_group.a.id]
          security_group_names = ["cache"]
        }
        """,
    )

    assert _edges(graph) == [
        (
            "boundary:a",
            "datastore:aws_elasticache_replication_group:x",
            "crosses_boundary",
            None,
            IN_GROUP,
        )
    ]
    assert _gaps(graph) == [("terraform.datastore_security_group_unresolved", "x")]


@pytest.mark.parametrize("kind", PUBLIC_ARGUMENT)
def test_publicly_accessible_datastore_is_reached_from_the_internet(tmp_path, kind):
    graph = _datastore(tmp_path, kind, "  publicly_accessible = true\n")

    assert _public_access(graph, f"datastore:{kind}:x") == ExposureState.PUBLIC
    (edge,) = graph.edges
    assert edge.reason == "Datastore is publicly accessible"
    assert edge.exposure.basis == "Terraform publicly_accessible true"
    assert [(item.file, item.resource_name) for item in edge.evidence] == [
        ("main.tf", "x")
    ]
    assert _gaps(graph) == []


@pytest.mark.parametrize("kind", PUBLIC_ARGUMENT)
def test_datastore_that_is_not_publicly_accessible_has_no_exposure(tmp_path, kind):
    graph = _datastore(tmp_path, kind, "  publicly_accessible = false\n")

    assert _public_access(graph, f"datastore:{kind}:x") is None
    assert _gaps(graph) == []


@pytest.mark.parametrize("kind", PRIVATE_BY_DEFAULT)
def test_unset_public_access_is_the_provider_default_of_false(tmp_path, kind):
    graph = _datastore(tmp_path, kind)

    assert _public_access(graph, f"datastore:{kind}:x") is None
    assert _gaps(graph) == []


@pytest.mark.parametrize("kind", PUBLIC_ARGUMENT)
@pytest.mark.parametrize(
    "value",
    ["var.public", '"true"', '"false"', "1", "0", '""', "[]", "null == null", "[true]"],
)
def test_public_access_that_is_not_a_literal_boolean_is_unknown(tmp_path, kind, value):
    graph = _datastore(tmp_path, kind, f"  publicly_accessible = {value}\n")

    assert _public_access(graph, f"datastore:{kind}:x") == ExposureState.UNKNOWN
    (edge,) = graph.edges
    assert edge.reason == "Datastore public access is unresolved"
    assert edge.exposure.basis == "Terraform publicly_accessible unresolved"
    assert _gaps(graph) == [("terraform.datastore_public_access_unresolved", "x")]
    (gap,) = _listed(graph)
    assert (
        gap.message == "Datastore publicly_accessible argument is not a literal boolean"
    )


def test_unset_public_access_of_a_redshift_cluster_is_unknown(tmp_path):
    """The provider default was true before version 6 and is false from it."""
    graph = _datastore(tmp_path, "aws_redshift_cluster")

    assert _public_access(graph, "datastore:aws_redshift_cluster:x") == (
        ExposureState.UNKNOWN
    )
    assert _gaps(graph) == [("terraform.datastore_public_access_unresolved", "x")]
    (gap,) = _listed(graph)
    assert gap.message == (
        "Datastore publicly_accessible argument is not set, and its default "
        "depends on the provider version"
    )


@pytest.mark.parametrize("body", ["", "  publicly_accessible = null\n"])
def test_unset_public_access_of_a_shard_group_is_unknown(tmp_path, body):
    """AWS decides by whether the VPC of the cluster has an internet gateway."""
    graph = _datastore(tmp_path, "aws_rds_shard_group", body)

    assert _public_access(graph, "datastore:aws_rds_shard_group:x") == (
        ExposureState.UNKNOWN
    )
    assert _gaps(graph) == [("terraform.datastore_public_access_unresolved", "x")]
    (gap,) = _listed(graph)
    assert gap.message == (
        "Datastore publicly_accessible argument is not set, and its default "
        "depends on the VPC of the cluster"
    )


@pytest.mark.parametrize(
    ("body", "state"),
    [
        # An Aurora cluster has no public access of its own. Its instances do.
        ('engine = "aurora-postgresql"', None),
        ('engine = "aurora-mysql"', None),
        ('engine = "aurora"', None),
        # A Multi-AZ DB cluster is public by default outside a subnet group
        # of its own.
        ('engine = "postgres"', ExposureState.PUBLIC),
        ('engine = "mysql"', ExposureState.PUBLIC),
        (
            'engine = "postgres"\n db_subnet_group_name = "default"',
            ExposureState.PUBLIC,
        ),
        ('engine = "postgres"\n db_subnet_group_name = "ledger"', None),
        (
            'engine = "postgres"\n db_subnet_group_name = aws_db_subnet_group.x.name',
            None,
        ),
        # A name that is not a literal can be the default group.
        (
            'engine = "postgres"\n db_subnet_group_name = var.subnets',
            ExposureState.UNKNOWN,
        ),
        # The engine decides which rule applies, so it has to be readable.
        ("engine = var.engine", ExposureState.UNKNOWN),
        ("", ExposureState.UNKNOWN),
        ('engine = var.engine\n db_subnet_group_name = "ledger"', None),
        ('engine = "notaurora"', ExposureState.PUBLIC),
    ],
)
def test_unset_public_access_of_an_rds_cluster(tmp_path, body, state):
    graph = _datastore(tmp_path, "aws_rds_cluster", f" {body}\n")

    assert _public_access(graph, "datastore:aws_rds_cluster:x") == state
    expected = (
        [("terraform.datastore_public_access_unresolved", "x")]
        if state == ExposureState.UNKNOWN
        else []
    )
    assert _gaps(graph) == expected
    if state == ExposureState.PUBLIC:
        (edge,) = graph.edges
        assert edge.exposure.basis == (
            "Terraform publicly_accessible default without a DB subnet group"
        )


def test_public_access_that_is_set_decides_for_an_aurora_cluster_too(tmp_path):
    graph = _datastore(
        tmp_path,
        "aws_rds_cluster",
        '  engine = "aurora-mysql"\n  publicly_accessible = true\n',
    )

    assert _public_access(graph, "datastore:aws_rds_cluster:x") == ExposureState.PUBLIC


@pytest.mark.parametrize("kind", sorted(set(GROUPS) - set(PUBLIC_ARGUMENT)))
def test_type_without_a_public_access_argument_has_no_exposure(tmp_path, kind):
    graph = _datastore(tmp_path, kind, "  publicly_accessible = true\n")

    assert _public_access(graph, f"datastore:{kind}:x") is None
    assert _gaps(graph) == []


def test_datastore_declared_twice_is_a_collision(tmp_path):
    body = 'resource "aws_db_instance" "x" {}\n'
    (tmp_path / "a.tf").write_bytes(body.encode("utf-8"))
    (tmp_path / "b.tf").write_bytes(body.encode("utf-8"))

    graph = parse_terraform_files(str(tmp_path))

    assert _types(graph) == {"datastore:aws_db_instance:x": NodeType.DATASTORE}
    assert {gap.code for gap in graph.coverage.gaps} == {
        "terraform.node_id_collision",
        NO_GROUP,
    }


def test_datastores_of_two_types_with_one_name_are_two_nodes(tmp_path):
    graph = _source(
        tmp_path,
        """
        resource "aws_db_instance" "x" {}
        resource "aws_rds_cluster" "x" {
          engine = "aurora-mysql"
        }
        """,
    )

    assert sorted(_types(graph)) == [
        "datastore:aws_db_instance:x",
        "datastore:aws_rds_cluster:x",
    ]
    assert _gaps(graph) == []


@pytest.mark.parametrize("entry", ["{a = 1}", "7", "true", "[aws_security_group.a.id]"])
def test_security_group_entry_that_is_not_a_reference_does_not_resolve(tmp_path, entry):
    graph = _source(
        tmp_path,
        f"""
        resource "aws_security_group" "a" {{}}
        resource "aws_db_instance" "x" {{
          vpc_security_group_ids = [{entry}]
        }}
        """,
    )

    assert _edges(graph) == []
    assert _gaps(graph) == [("terraform.datastore_security_group_unresolved", "x")]


# Plan mode.


def _planned(kind, values, name="x", address=None):
    return {
        "address": address or f"{kind}.{name}",
        "mode": "managed",
        "type": kind,
        "name": name,
        "values": values,
    }


def _plan(tmp_path, resources, changes=None):
    changes = changes or {}
    plan = {
        "format_version": "1.2",
        "complete": True,
        "planned_values": {"root_module": {"resources": resources}},
        "resource_changes": [
            {
                "address": resource["address"],
                "change": changes.get(resource["address"], {"actions": ["create"]}),
            }
            for resource in resources
        ],
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), encoding="utf-8")
    return parse_terraform_plan(path)


GROUP = _planned("aws_security_group", {"id": "sg-1", "ingress": [], "egress": []}, "a")


@pytest.mark.parametrize("kind", sorted(GROUPS))
def test_plan_types_each_datastore(tmp_path, kind):
    graph = _plan(tmp_path, [_planned(kind, {"publicly_accessible": False})])

    assert _types(graph) == {f"datastore:{kind}:x": NodeType.DATASTORE}
    assert _edges(graph) == []
    assert _gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0
    (node,) = graph.nodes
    assert node.name == "x"
    assert [(item.file, item.resource_name) for item in node.evidence] == [
        ("plan.json", f"{kind}.x")
    ]


def test_plan_datastore_in_a_module_keeps_its_address(tmp_path):
    address = "module.data.aws_db_instance.x"
    graph = _plan(
        tmp_path,
        [_planned("aws_db_instance", {"publicly_accessible": False}, address=address)],
    )

    assert _types(graph) == {f"datastore:aws_db_instance:{address}": NodeType.DATASTORE}


@pytest.mark.parametrize("kind", WITH_GROUPS)
def test_plan_relates_a_datastore_to_its_security_groups(tmp_path, kind):
    other = _planned("aws_security_group", {"id": "sg-2"}, "b")
    values = {"publicly_accessible": False, GROUPS[kind]: ["sg-2", "sg-1", "sg-2"]}

    graph = _plan(tmp_path, [_planned(kind, values), GROUP, other])

    assert _edges(graph) == [
        (f"boundary:{name}", f"datastore:{kind}:x", "crosses_boundary", None, IN_GROUP)
        for name in ("a", "b")
    ]
    assert _gaps(graph) == []
    edge, _ = graph.edges
    assert [(item.file, item.resource_name) for item in edge.evidence] == [
        ("plan.json", f"{kind}.x")
    ]


def test_plan_does_not_read_groups_of_a_type_without_them(tmp_path):
    values = {"publicly_accessible": False, "vpc_security_group_ids": ["sg-1"]}

    graph = _plan(tmp_path, [_planned("aws_rds_cluster_instance", values), GROUP])

    assert _edges(graph) == []
    assert _gaps(graph) == []


def test_plan_group_that_is_not_in_the_plan_is_a_coverage_gap(tmp_path):
    values = {"publicly_accessible": False, "vpc_security_group_ids": ["sg-1", "sg-9"]}

    graph = _plan(tmp_path, [_planned("aws_db_instance", values), GROUP])

    assert _edges(graph) == [
        (
            "boundary:a",
            "datastore:aws_db_instance:x",
            "crosses_boundary",
            None,
            IN_GROUP,
        )
    ]
    assert _gaps(graph) == [
        ("terraform.datastore_security_group_unresolved", "aws_db_instance.x")
    ]
    (gap,) = graph.coverage.gaps
    assert gap.message == (
        "A security group of this datastore is not in the plan, so rules into "
        "it are not related to the datastore"
    )


def test_plan_group_id_that_two_groups_share_is_not_resolved(tmp_path):
    twin = _planned("aws_security_group", {"id": "sg-1"}, "b")
    values = {"publicly_accessible": False, "vpc_security_group_ids": ["sg-1"]}

    graph = _plan(tmp_path, [_planned("aws_db_instance", values), GROUP, twin])

    assert _edges(graph) == []
    assert _gaps(graph) == [
        ("terraform.datastore_security_group_unresolved", "aws_db_instance.x")
    ]


@pytest.mark.parametrize("mask", [True, [True], [False, True]])
def test_plan_groups_that_are_unknown_are_a_coverage_gap(tmp_path, mask):
    values = {"publicly_accessible": False, "vpc_security_group_ids": ["sg-1"]}
    change = {"actions": ["create"], "after_unknown": {"vpc_security_group_ids": mask}}

    graph = _plan(
        tmp_path,
        [_planned("aws_db_instance", values), GROUP],
        {"aws_db_instance.x": change},
    )

    assert _edges(graph) == []
    assert _gaps(graph) == [("terraform.plan_value_unavailable", "aws_db_instance.x")]


@pytest.mark.parametrize("groups", ["sg-1", [1], [["sg-1"]], {"a": "sg-1"}, 7])
def test_plan_groups_of_another_shape_are_a_coverage_gap(tmp_path, groups):
    values = {"publicly_accessible": False, "vpc_security_group_ids": groups}

    graph = _plan(tmp_path, [_planned("aws_db_instance", values), GROUP])

    assert _edges(graph) == []
    assert _gaps(graph) == [("terraform.plan_value_unmodeled", "aws_db_instance.x")]
    (gap,) = graph.coverage.gaps
    assert gap.message == "Planned field vpc_security_group_ids is not a list of IDs"


@pytest.mark.parametrize("groups", [None, []])
def test_plan_datastore_without_groups_is_in_the_default_group(tmp_path, groups):
    values = {"publicly_accessible": False, "vpc_security_group_ids": groups}

    graph = _plan(tmp_path, [_planned("aws_db_instance", values), GROUP])

    assert _edges(graph) == []
    assert [(gap.code, gap.resource) for gap in graph.coverage.gaps] == [
        (NO_GROUP, "aws_db_instance.x")
    ]


def test_plan_groups_given_by_name_are_a_coverage_gap(tmp_path):
    values = {"security_group_names": ["cache"]}

    graph = _plan(tmp_path, [_planned("aws_elasticache_replication_group", values)])

    assert _gaps(graph) == [
        (
            "terraform.datastore_security_group_unresolved",
            "aws_elasticache_replication_group.x",
        )
    ]


def test_plan_groups_given_by_id_are_related_beside_groups_given_by_name(tmp_path):
    kind = "aws_elasticache_replication_group"
    values = {"security_group_ids": ["sg-1"], "security_group_names": ["cache"]}

    graph = _plan(tmp_path, [_planned(kind, values), GROUP])

    assert _edges(graph) == [
        ("boundary:a", f"datastore:{kind}:x", "crosses_boundary", None, IN_GROUP)
    ]
    assert _gaps(graph) == [
        ("terraform.datastore_security_group_unresolved", f"{kind}.x")
    ]


@pytest.mark.parametrize(
    "kind", ["aws_db_instance", "aws_rds_cluster", "aws_elasticache_cluster"]
)
def test_plan_group_names_are_not_read_for_other_types(tmp_path, kind):
    values = {
        "engine": "aurora-mysql",
        "publicly_accessible": False,
        "security_group_names": ["cache"],
    }

    graph = _plan(tmp_path, [_planned(kind, values)])

    assert _edges(graph) == []
    assert _gaps(graph) == []


@pytest.mark.parametrize("kind", PUBLIC_ARGUMENT)
def test_plan_publicly_accessible_datastore_is_public(tmp_path, kind):
    graph = _plan(tmp_path, [_planned(kind, {"publicly_accessible": True})])

    assert _public_access(graph, f"datastore:{kind}:x") == ExposureState.PUBLIC
    assert _gaps(graph) == []


@pytest.mark.parametrize("kind", PUBLIC_ARGUMENT)
def test_plan_public_access_that_is_unknown_is_unknown_exposure(tmp_path, kind):
    change = {"actions": ["create"], "after_unknown": {"publicly_accessible": True}}

    graph = _plan(tmp_path, [_planned(kind, {})], {f"{kind}.x": change})

    assert _public_access(graph, f"datastore:{kind}:x") == ExposureState.UNKNOWN
    assert _gaps(graph) == [("terraform.plan_value_unavailable", f"{kind}.x")]


@pytest.mark.parametrize("kind", PUBLIC_ARGUMENT)
@pytest.mark.parametrize(
    ("values", "code", "message"),
    [
        (
            {},
            "terraform.plan_value_unavailable",
            "Planned field publicly_accessible is absent",
        ),
        (
            {"publicly_accessible": "true"},
            "terraform.plan_value_unmodeled",
            "Datastore publicly_accessible field is not boolean",
        ),
        (
            {"publicly_accessible": 1},
            "terraform.plan_value_unmodeled",
            "Datastore publicly_accessible field is not boolean",
        ),
    ],
)
def test_plan_public_access_that_is_absent_or_not_boolean_is_unknown(
    tmp_path, kind, values, code, message
):
    graph = _plan(tmp_path, [_planned(kind, values)])

    assert _public_access(graph, f"datastore:{kind}:x") == ExposureState.UNKNOWN
    assert [(gap.code, gap.message) for gap in _listed(graph)] == [(code, message)]


@pytest.mark.parametrize(
    "kind", sorted(set(PUBLIC_ARGUMENT) - set(DEFAULT_NOT_PLANNED))
)
def test_plan_public_access_that_is_null_is_unknown(tmp_path, kind):
    graph = _plan(tmp_path, [_planned(kind, {"publicly_accessible": None})])

    assert _public_access(graph, f"datastore:{kind}:x") == ExposureState.UNKNOWN
    assert [(gap.code, gap.message) for gap in _listed(graph)] == [
        (
            "terraform.plan_value_unavailable",
            "Planned field publicly_accessible is absent",
        )
    ]


@pytest.mark.parametrize("engine", ["aurora-postgresql", "aurora-mysql", "aurora"])
@pytest.mark.parametrize(
    "change",
    [
        {"actions": ["create"]},
        {"actions": ["create"], "after_unknown": {"publicly_accessible": True}},
    ],
)
def test_plan_aurora_cluster_has_no_public_access_of_its_own(tmp_path, engine, change):
    graph = _plan(
        tmp_path,
        [_planned("aws_rds_cluster", {"engine": engine})],
        {"aws_rds_cluster.x": change},
    )

    assert _public_access(graph, "datastore:aws_rds_cluster:x") is None
    assert _gaps(graph) == []


def test_plan_aurora_cluster_that_plans_public_access_is_public(tmp_path):
    values = {"engine": "aurora-mysql", "publicly_accessible": True}

    graph = _plan(tmp_path, [_planned("aws_rds_cluster", values)])

    assert _public_access(graph, "datastore:aws_rds_cluster:x") == ExposureState.PUBLIC


@pytest.mark.parametrize("kind", sorted(set(GROUPS) - set(PUBLIC_ARGUMENT)))
def test_plan_type_without_a_public_access_argument_has_no_exposure(tmp_path, kind):
    graph = _plan(tmp_path, [_planned(kind, {"publicly_accessible": True})])

    assert _public_access(graph, f"datastore:{kind}:x") is None
    assert _gaps(graph) == []


# Scoring and policy.

RULE = "boundary:app->boundary:ledger:crosses_boundary"
MEMBER = f"boundary:ledger->{LEDGER}:crosses_boundary"
PUBLIC = f"endpoint:public->{LEDGER}:crosses_boundary"


def _findings(report):
    return {
        item["id"]: (item["score"], item["severity"], item["signals"])
        for item in report["findings"]
    }


def _change(tmp_path, base, head, alone=False):
    base_graph = _reproduction(tmp_path / "base", **base)
    head_graph = _reproduction(tmp_path / "head", **head)
    diff = compute_diff(base_graph, head_graph)
    return diff, assess_diff_risk(diff, None if alone else head_graph)


def test_new_rule_into_the_group_of_a_datastore_is_a_path_to_it(tmp_path):
    _, report = _change(tmp_path, {}, {"rule": GROUP_RULE})

    assert _findings(report) == {
        RULE: (
            8,
            "high",
            [
                "edge_type=crosses_boundary",
                "sensitive_destination",
                "network_exposure_rule",
            ],
        )
    }


def test_new_rule_into_a_group_without_a_datastore_is_not(tmp_path):
    _, report = _change(
        tmp_path, {"arguments": ""}, {"arguments": "", "rule": GROUP_RULE}
    )

    assert _findings(report) == {
        RULE: (5, "medium", ["edge_type=crosses_boundary", "network_exposure_rule"])
    }


def test_datastore_that_joins_a_security_group_is_a_high_finding(tmp_path):
    """Everything that the group admits now reaches a datastore."""
    _, report = _change(tmp_path, {"arguments": ""}, {})

    assert _findings(report) == {
        MEMBER: (7, "high", ["edge_type=crosses_boundary", "sensitive_destination"])
    }


def test_rule_added_while_the_datastore_leaves_the_group_is_an_ordinary_rule(
    tmp_path,
):
    _, report = _change(tmp_path, {}, {"arguments": "", "rule": GROUP_RULE})

    assert _findings(report) == {
        RULE: (5, "medium", ["edge_type=crosses_boundary", "network_exposure_rule"])
    }


@pytest.mark.parametrize("alone", [False, True])
def test_new_datastore_with_its_group_and_a_rule(tmp_path, alone):
    """Scored the same from the diff alone when the change adds all of it."""
    base = _source(tmp_path / "base", 'resource "aws_security_group" "app" {}\n')
    head = _reproduction(tmp_path / "head", rule=GROUP_RULE)
    diff = compute_diff(base, head)

    findings = _findings(assess_diff_risk(diff, None if alone else head))

    assert findings[RULE][0] == 8
    assert findings[MEMBER][0] == 7
    assert findings[LEDGER] == (1, "low", ["node_type=datastore"])
    assert findings["boundary:ledger"][0] == 3


def test_datastore_made_publicly_accessible_is_a_critical_finding(tmp_path):
    diff, report = _change(
        tmp_path, {}, {"arguments": ATTACHED + "  publicly_accessible = true\n"}
    )

    assert _findings(report)[PUBLIC] == (
        10,
        "critical",
        [
            "edge_type=crosses_boundary",
            "exposure=public",
            "public_source",
            "sensitive_destination",
        ],
    )
    assert [edge.from_node for edge in diff.added_edges] == ["endpoint:public"]
    assert diff.removed_edges == []


def test_datastore_made_private_again_removes_the_public_relationship(tmp_path):
    diff, report = _change(
        tmp_path, {"arguments": ATTACHED + "  publicly_accessible = true\n"}, {}
    )

    assert diff.added_edges == []
    assert [(edge.from_node, edge.to_node) for edge in diff.removed_edges] == [
        ("endpoint:public", LEDGER)
    ]
    assert [node.id for node in diff.removed_nodes] == ["endpoint:public"]


def _policy(tmp_path, settings=""):
    path = tmp_path / "policy.yaml"
    path.write_text(
        f"rules:\n  - type: no_new_public_ingress{settings}\n", encoding="utf-8"
    )
    return str(path)


def test_policy_blocks_a_datastore_that_becomes_publicly_accessible(tmp_path):
    diff, _ = _change(tmp_path, {}, {"arguments": "  publicly_accessible = true\n"})

    assert [item["message"] for item in check_policy(diff, _policy(tmp_path))] == [
        f"New public ingress: endpoint:public -> {LEDGER}"
    ]


def test_policy_blocks_public_access_that_is_unresolved_by_default(tmp_path):
    diff, _ = _change(
        tmp_path, {}, {"arguments": "  publicly_accessible = var.public\n"}
    )

    blocked = check_policy(diff, _policy(tmp_path))
    allowed = check_policy(diff, _policy(tmp_path, "\n    unknown_exposure: allow"))

    assert len(blocked) == 1
    assert "unknown" in blocked[0]["message"].lower()
    assert allowed == []


def test_world_rule_into_the_group_of_a_datastore_is_critical(tmp_path):
    world = """
    ingress {
      from_port   = 5432
      to_port     = 5432
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
"""
    _, report = _change(tmp_path, {}, {"rule": world})

    score, severity, signals = _findings(report)[
        "endpoint:public->boundary:ledger:crosses_boundary"
    ]
    assert (score, severity) == (10, "critical")
    assert "sensitive_destination" in signals
    assert "public_source" in signals


def _graph(nodes, edges):
    return BoundaryGraph(nodes, edges)


def _member(source, destination="datastore:aws_db_instance:x"):
    return Edge(source, destination, EdgeType.CROSSES_BOUNDARY, [], reason=IN_GROUP)


def test_only_a_boundary_around_a_datastore_is_a_sensitive_destination():
    """A workload or an endpoint with a relationship to one is not."""
    store = Node("datastore:aws_db_instance:x", NodeType.DATASTORE, "x")
    nodes = [
        store,
        Node("workload:ec2:web", NodeType.WORKLOAD, "web"),
        Node("endpoint:aws_lb:api", NodeType.ENDPOINT, "api"),
        Node("boundary:sg", NodeType.BOUNDARY, "sg"),
        Node("boundary:caller", NodeType.BOUNDARY, "caller"),
    ]
    existing = [
        _member("workload:ec2:web"),
        _member("endpoint:aws_lb:api"),
        _member("boundary:sg"),
    ]
    added = [
        Edge("boundary:caller", target, EdgeType.CROSSES_BOUNDARY, [])
        for target in ("workload:ec2:web", "endpoint:aws_lb:api", "boundary:sg")
    ]
    head = _graph(nodes, existing + added)

    findings = _findings(assess_diff_risk(Diff([], [], added, []), head))

    assert {key.split("->")[1]: value[2] for key, value in findings.items()} == {
        "workload:ec2:web:crosses_boundary": ["edge_type=crosses_boundary"],
        "endpoint:aws_lb:api:crosses_boundary": ["edge_type=crosses_boundary"],
        "boundary:sg:crosses_boundary": [
            "edge_type=crosses_boundary",
            "sensitive_destination",
        ],
    }


def test_boundary_with_a_relationship_to_a_workload_is_not_sensitive():
    nodes = [
        Node("workload:ec2:web", NodeType.WORKLOAD, "web"),
        Node("boundary:sg", NodeType.BOUNDARY, "sg"),
        Node("boundary:caller", NodeType.BOUNDARY, "caller"),
    ]
    added = [Edge("boundary:caller", "boundary:sg", EdgeType.CROSSES_BOUNDARY, [])]
    head = _graph(nodes, [_member("boundary:sg", "workload:ec2:web"), *added])

    findings = _findings(assess_diff_risk(Diff([], [], added, []), head))

    assert list(findings.values()) == [(4, "medium", ["edge_type=crosses_boundary"])]


@pytest.mark.parametrize(
    "relationship",
    [
        Edge("boundary:sg", "datastore:aws_db_instance:x", EdgeType.CALLS, []),
        Edge(
            "boundary:sg",
            "datastore:aws_db_instance:x",
            EdgeType.ASSUMES_IDENTITY,
            [],
        ),
    ],
)
def test_another_kind_of_relationship_to_a_datastore_is_not_membership(relationship):
    nodes = [
        Node("datastore:aws_db_instance:x", NodeType.DATASTORE, "x"),
        Node("boundary:sg", NodeType.BOUNDARY, "sg"),
        Node("boundary:caller", NodeType.BOUNDARY, "caller"),
    ]
    added = [Edge("boundary:caller", "boundary:sg", EdgeType.CROSSES_BOUNDARY, [])]
    head = _graph(nodes, [relationship, *added])

    findings = _findings(assess_diff_risk(Diff([], [], added, []), head))

    assert findings["boundary:caller->boundary:sg:crosses_boundary"] == (
        4,
        "medium",
        ["edge_type=crosses_boundary"],
    )
