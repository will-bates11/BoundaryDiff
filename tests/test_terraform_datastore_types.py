"""Domains as datastores, and a datastore that names no security group.

An OpenSearch or Elasticsearch domain takes its security groups in a nested
vpc_options block, and without that block its endpoint is on the internet. A
datastore that names no security group is in the default group of its VPC,
whose rules no scan sees, so it is a coverage gap.
"""

import json
import textwrap
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import NodeType
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_datastores import DATASTORE_TYPES
from boundarydiff.parsers.terraform_plan import parse_terraform_plan
from boundarydiff.parsers.terraform_types import (
    AWS_ACCESS_TYPES,
    PLAN_TYPES,
    SOURCE_TYPES,
)

ROOT = Path(__file__).resolve().parents[1]
DOMAINS = ["aws_elasticsearch_domain", "aws_opensearch_domain"]
# Type -> the argument of the resource itself that lists its security groups.
ARGUMENTS = {
    "aws_db_instance": "vpc_security_group_ids",
    "aws_dax_cluster": "security_group_ids",
    "aws_docdb_cluster": "vpc_security_group_ids",
    "aws_docdbelastic_cluster": "vpc_security_group_ids",
    "aws_elasticache_cluster": "security_group_ids",
    "aws_elasticache_replication_group": "security_group_ids",
    "aws_elasticache_serverless_cache": "security_group_ids",
    "aws_memorydb_cluster": "security_group_ids",
    "aws_mq_broker": "security_groups",
    "aws_neptune_cluster": "vpc_security_group_ids",
    "aws_rds_cluster": "vpc_security_group_ids",
    "aws_redshift_cluster": "vpc_security_group_ids",
    "aws_redshiftserverless_workgroup": "security_group_ids",
    "aws_timestreaminfluxdb_db_cluster": "vpc_security_group_ids",
    "aws_timestreaminfluxdb_db_instance": "vpc_security_group_ids",
    "aws_db_proxy": "vpc_security_group_ids",
    "aws_db_proxy_endpoint": "vpc_security_group_ids",
    "aws_msk_vpc_connection": "security_groups",
    "aws_neptunegraph_private_graph_endpoint": "vpc_security_group_ids",
    "aws_opensearchserverless_vpc_endpoint": "security_group_ids",
    "aws_redshift_endpoint_access": "vpc_security_group_ids",
    "aws_redshiftserverless_endpoint_access": "vpc_security_group_ids",
    "aws_efs_mount_target": "security_groups",
    "aws_fsx_file_cache": "security_group_ids",
    "aws_fsx_lustre_file_system": "security_group_ids",
    "aws_fsx_ontap_file_system": "security_group_ids",
    "aws_fsx_openzfs_file_system": "security_group_ids",
    "aws_fsx_windows_file_system": "security_group_ids",
    "aws_s3files_mount_target": "security_groups",
}
# Types whose security groups are in a nested block, and that are inside a
# VPC whatever the block says. tests/test_terraform_datastore_settings.py.
BLOCKS = [
    "aws_elasticsearch_vpc_endpoint",
    "aws_finspace_kx_cluster",
    "aws_msk_cluster",
    "aws_msk_serverless_cluster",
    "aws_opensearch_vpc_endpoint",
]
# Types that take no security group.
UNGROUPED = [
    "aws_lightsail_database",
    "aws_neptunegraph_graph",
    "aws_rds_shard_group",
]
# An instance is in the security groups of its cluster.
INSTANCES = [
    "aws_docdb_cluster_instance",
    "aws_neptune_cluster_instance",
    "aws_rds_cluster_instance",
]
DEFAULT = "terraform.datastore_security_group_default"
UNRESOLVED = "terraform.datastore_security_group_unresolved"
PUBLIC_UNRESOLVED = "terraform.datastore_public_access_unresolved"
UNAVAILABLE = "terraform.plan_value_unavailable"
UNMODELED = "terraform.plan_value_unmodeled"
DEFAULT_MESSAGE = (
    "This datastore names no security group, so it is in the default "
    "security group of its VPC, whose rules are outside the scan"
)
GROUPS = 'resource "aws_security_group" "a" {}\nresource "aws_security_group" "b" {}\n'
REPRODUCTION = """
resource "aws_security_group" "app" {
  name = "app"
}

resource "aws_security_group" "docs" {
  name = "docs"
%s}

resource "aws_docdb_cluster" "docs" {
  cluster_identifier     = "docs"
  vpc_security_group_ids = [aws_security_group.docs.id]
}
"""
RULE = """  ingress {
    from_port       = 27017
    to_port         = 27017
    protocol        = "tcp"
    security_groups = [aws_security_group.app.id]
  }
"""
SEARCH = """
resource "aws_opensearch_domain" "search" {
  domain_name = "search"
}
"""


def source(tmp_path, text, name="main.tf"):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(textwrap.dedent(text).encode("utf-8"))
    return parse_terraform_files(str(tmp_path))


def domain(kind, body=""):
    return f'resource "{kind}" "x" {{\n  domain_name = "x"\n{body}}}\n'


def gaps(graph):
    # What is behind a proxy or an endpoint is in test_datastore_fronts.py.
    return [
        (gap.code, gap.resource)
        for gap in graph.coverage.gaps
        if gap.code != "terraform.datastore_behind_unresolved"
    ]


def messages(graph):
    return [
        gap.message
        for gap in graph.coverage.gaps
        if gap.code != "terraform.datastore_behind_unresolved"
    ]


def types(graph):
    return {node.id: node.type for node in graph.nodes}


def edges(graph):
    return sorted(
        (
            edge.from_node,
            edge.to_node,
            edge.exposure.state.value if edge.exposure else None,
        )
        for edge in graph.edges
    )


def findings(report):
    return {
        item["id"]: (item["score"], item["severity"], item["signals"])
        for item in report["findings"]
    }


# The reproduction of the issue.


def test_reproduction_types_the_cluster_and_the_domain(tmp_path):
    graph = source(tmp_path, REPRODUCTION % RULE + SEARCH)

    assert types(graph) == {
        "boundary:app": NodeType.BOUNDARY,
        "boundary:docs": NodeType.BOUNDARY,
        "datastore:aws_docdb_cluster:docs": NodeType.DATASTORE,
        "datastore:aws_opensearch_domain:search": NodeType.DATASTORE,
        "endpoint:public": NodeType.ENDPOINT,
    }
    assert edges(graph) == [
        ("boundary:app", "boundary:docs", None),
        ("boundary:docs", "datastore:aws_docdb_cluster:docs", None),
        ("endpoint:public", "datastore:aws_opensearch_domain:search", "public"),
    ]
    assert gaps(graph) == []
    assert graph.coverage.status == "complete"
    assert graph.coverage.unmodeled_resources == 0


def test_reproduction_scores_the_rule_as_a_path_to_a_datastore(tmp_path):
    base = source(tmp_path / "base", REPRODUCTION % "")
    head = source(tmp_path / "head", REPRODUCTION % RULE + SEARCH)

    found = findings(assess_diff_risk(compute_diff(base, head), head))

    score, severity, signals = found["boundary:app->boundary:docs:crosses_boundary"]
    assert (score, severity) == (8, "high")
    assert "sensitive_destination" in signals
    public = "endpoint:public->datastore:aws_opensearch_domain:search:crosses_boundary"
    # Without an access policy the domain takes signed requests alone.
    assert found[public][:2] == (7, "high")


def test_reproduction_is_complete_for_the_command(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.tf").write_bytes(
        (REPRODUCTION % RULE + SEARCH).encode("utf-8")
    )

    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--path",
            str(tmp_path / "src"),
            "--out",
            str(tmp_path / "out"),
            "--require-complete",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "Scan coverage: complete (1 inputs, 0 gaps)" in result.output


FILES = """
resource "aws_security_group" "app" {
  name = "app"
}

resource "aws_security_group" "files" {
  name = "files"
%s}

resource "aws_efs_mount_target" "files" {
  file_system_id  = aws_efs_file_system.files.id
  subnet_id       = "subnet-1"
  security_groups = [aws_security_group.files.id]
}

resource "aws_efs_file_system" "files" {}
"""


def test_path_to_a_file_system_is_a_path_to_a_datastore(tmp_path):
    base = source(tmp_path / "base", FILES % "")
    head = source(tmp_path / "head", FILES % RULE.replace("27017", "2049"))

    found = findings(assess_diff_risk(compute_diff(base, head), head))

    score, severity, signals = found["boundary:app->boundary:files:crosses_boundary"]
    assert (score, severity) == (8, "high")
    assert "sensitive_destination" in signals
    # The mount target has the security groups. The file system is counted.
    assert types(head)["datastore:aws_efs_mount_target:files"] == NodeType.DATASTORE
    assert "datastore:aws_efs_file_system:files" not in types(head)
    assert gaps(head) == []
    assert head.coverage.unmodeled_resources == 1


# A domain in source mode.


@pytest.mark.parametrize("kind", DOMAINS)
def test_domain_without_vpc_options_is_reached_from_the_internet(tmp_path, kind):
    graph = source(tmp_path, domain(kind))

    assert types(graph) == {
        f"datastore:{kind}:x": NodeType.DATASTORE,
        "endpoint:public": NodeType.ENDPOINT,
    }
    assert edges(graph) == [("endpoint:public", f"datastore:{kind}:x", "public")]
    (edge,) = graph.edges
    assert edge.reason == "Datastore endpoint is public and admits IAM principals alone"
    assert edge.exposure.basis == "Terraform domain without vpc_options"
    assert [(item.file, item.resource_name) for item in edge.evidence] == [
        ("main.tf", "x")
    ]
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


@pytest.mark.parametrize("kind", DOMAINS)
def test_deny_in_the_access_policy_of_a_domain_does_not_close_it(tmp_path, kind):
    policy = """  access_policies = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Deny"
      Principal = "*"
      Action    = "es:*"
      Resource  = "*"
    }]
  })
"""
    graph = source(tmp_path, domain(kind, policy))

    assert edges(graph) == [("endpoint:public", f"datastore:{kind}:x", "public")]
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", DOMAINS)
@pytest.mark.parametrize("argument", ["security_group_ids", "vpc_security_group_ids"])
def test_groups_of_a_domain_are_read_from_the_block_only(tmp_path, kind, argument):
    body = f"  {argument} = [aws_security_group.a.id]\n"
    graph = source(tmp_path, GROUPS + domain(kind, body))

    assert edges(graph) == [("endpoint:public", f"datastore:{kind}:x", "public")]
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", DOMAINS)
def test_domain_in_a_vpc_is_related_to_each_of_its_security_groups(tmp_path, kind):
    body = """  vpc_options {
    subnet_ids = ["subnet-1"]
    security_group_ids = [
      aws_security_group.a.id,
      aws_security_group.b.id,
      aws_security_group.a.id,
    ]
  }
"""
    graph = source(tmp_path, GROUPS + domain(kind, body))

    assert edges(graph) == [
        ("boundary:a", f"datastore:{kind}:x", None),
        ("boundary:b", f"datastore:{kind}:x", None),
    ]
    assert {edge.reason for edge in graph.edges} == {"Datastore is in security group"}
    assert "endpoint:public" not in types(graph)
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", DOMAINS)
@pytest.mark.parametrize(
    "groups",
    [
        '["sg-0123456789abcdef0"]',
        "[var.group]",
        "var.groups",
        "[aws_security_group.missing.id]",
        "[aws_iam_role.a.id]",
    ],
)
def test_group_of_a_domain_that_does_not_resolve_is_a_gap(tmp_path, kind, groups):
    body = f"  vpc_options {{\n    security_group_ids = {groups}\n  }}\n"
    graph = source(tmp_path, GROUPS + domain(kind, body))

    assert edges(graph) == []
    assert gaps(graph) == [(UNRESOLVED, "x")]


@pytest.mark.parametrize("kind", DOMAINS)
def test_resolved_group_of_a_domain_is_kept_beside_an_unresolved_one(tmp_path, kind):
    body = (
        "  vpc_options {\n"
        "    security_group_ids = [aws_security_group.a.id, var.other]\n"
        "  }\n"
    )
    graph = source(tmp_path, GROUPS + domain(kind, body))

    assert edges(graph) == [("boundary:a", f"datastore:{kind}:x", None)]
    assert gaps(graph) == [(UNRESOLVED, "x")]


@pytest.mark.parametrize("kind", DOMAINS)
def test_group_of_a_domain_is_followed_through_a_local(tmp_path, kind):
    body = "  vpc_options {\n    security_group_ids = [local.group]\n  }\n"
    graph = source(
        tmp_path,
        GROUPS
        + "locals {\n  group = aws_security_group.b.id\n}\n"
        + domain(kind, body),
    )

    assert edges(graph) == [("boundary:b", f"datastore:{kind}:x", None)]
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", DOMAINS)
@pytest.mark.parametrize(
    "groups", ["", "    security_group_ids = []\n", "    security_group_ids = null\n"]
)
def test_domain_in_a_vpc_that_names_no_group_is_a_gap(tmp_path, kind, groups):
    body = f'  vpc_options {{\n    subnet_ids = ["subnet-1"]\n{groups}  }}\n'
    graph = source(tmp_path, domain(kind, body))

    assert edges(graph) == []
    assert gaps(graph) == [(DEFAULT, "x")]
    assert messages(graph) == [DEFAULT_MESSAGE]


@pytest.mark.parametrize("kind", DOMAINS)
def test_domain_with_a_generated_block_has_unknown_exposure(tmp_path, kind):
    body = """  dynamic "vpc_options" {
    for_each = var.private ? [1] : []
    content {
      subnet_ids         = ["subnet-1"]
      security_group_ids = [aws_security_group.a.id]
    }
  }
"""
    graph = source(tmp_path, GROUPS + domain(kind, body))

    assert edges(graph) == [("endpoint:public", f"datastore:{kind}:x", "unknown")]
    (edge,) = graph.edges
    assert edge.reason == "Datastore public access is unresolved"
    assert edge.exposure.basis == "Terraform vpc_options unresolved"
    assert gaps(graph) == [(PUBLIC_UNRESOLVED, "x")]
    assert messages(graph) == [
        "Domain vpc_options block is generated, so its endpoint and its "
        "security groups are not known"
    ]


@pytest.mark.parametrize("kind", DOMAINS)
def test_written_block_decides_beside_a_generated_one(tmp_path, kind):
    body = """  vpc_options {
    security_group_ids = [aws_security_group.a.id]
  }
  dynamic "vpc_options" {
    for_each = var.more
    content {
      security_group_ids = [aws_security_group.b.id]
    }
  }
"""
    graph = source(tmp_path, GROUPS + domain(kind, body))

    assert edges(graph) == [("boundary:a", f"datastore:{kind}:x", None)]
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", DOMAINS)
def test_generated_block_of_another_type_leaves_the_domain_public(tmp_path, kind):
    body = """  dynamic "log_publishing_options" {
    for_each = var.logs
    content {
      log_type = log_publishing_options.value
    }
  }
"""
    graph = source(tmp_path, domain(kind, body))

    assert edges(graph) == [("endpoint:public", f"datastore:{kind}:x", "public")]
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", DOMAINS)
def test_groups_of_every_block_of_a_domain_are_read(tmp_path, kind):
    body = (
        "  vpc_options {\n    security_group_ids = [aws_security_group.a.id]\n  }\n"
        "  vpc_options {\n    security_group_ids = [aws_security_group.b.id]\n  }\n"
    )
    graph = source(tmp_path, GROUPS + domain(kind, body))

    assert edges(graph) == [
        ("boundary:a", f"datastore:{kind}:x", None),
        ("boundary:b", f"datastore:{kind}:x", None),
    ]
    assert gaps(graph) == []


def test_domain_in_a_subdirectory_keeps_its_directory_in_the_id(tmp_path):
    body = "  vpc_options {\n    security_group_ids = [aws_security_group.a.id]\n  }\n"
    graph = source(
        tmp_path, GROUPS + domain("aws_opensearch_domain", body), "prod/main.tf"
    )

    assert edges(graph) == [
        ("boundary:prod/a", "datastore:aws_opensearch_domain:prod/x", None)
    ]


def json_domain(tmp_path, kind, block, **arguments):
    body = {"domain_name": "x", **arguments}
    if block is not ...:
        body["vpc_options"] = block
    configuration = {"resource": {"aws_security_group": {"a": {}}, kind: {"x": body}}}
    return source(tmp_path, json.dumps(configuration), "main.tf.json")


@pytest.mark.parametrize("kind", DOMAINS)
@pytest.mark.parametrize(
    "block",
    [
        {"security_group_ids": ["${aws_security_group.a.id}"]},
        [{"security_group_ids": ["${aws_security_group.a.id}"]}],
    ],
    ids=["object", "array"],
)
def test_block_of_a_domain_in_the_json_syntax(tmp_path, kind, block):
    graph = json_domain(tmp_path, kind, block)

    assert edges(graph) == [("boundary:a", f"datastore:{kind}:x", None)]
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", DOMAINS)
@pytest.mark.parametrize("block", [..., None, []], ids=["unset", "null", "empty"])
def test_domain_without_a_block_in_the_json_syntax_is_public(tmp_path, kind, block):
    graph = json_domain(tmp_path, kind, block)

    assert edges(graph) == [("endpoint:public", f"datastore:{kind}:x", "public")]
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", DOMAINS)
def test_generated_blocks_that_are_no_blocks_generate_none(tmp_path, kind):
    graph = json_domain(tmp_path, kind, ..., dynamic=["vpc_options", 1])

    assert edges(graph) == [("endpoint:public", f"datastore:{kind}:x", "public")]
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", DOMAINS)
@pytest.mark.parametrize(
    "block",
    ["${var.options}", 1, ["x"], [{"security_group_ids": []}, "x"]],
    ids=["string", "number", "list of strings", "block and string"],
)
def test_block_of_a_domain_that_is_no_block_has_unknown_exposure(tmp_path, kind, block):
    graph = json_domain(tmp_path, kind, block)

    assert edges(graph) == [("endpoint:public", f"datastore:{kind}:x", "unknown")]
    assert gaps(graph) == [(PUBLIC_UNRESOLVED, "x")]
    assert messages(graph) == ["Domain vpc_options argument is not a block"]


# A datastore that names no security group, in source mode.


@pytest.mark.parametrize("kind", sorted(ARGUMENTS))
@pytest.mark.parametrize("groups", ["", "{argument} = []", "{argument} = null"])
def test_datastore_that_names_no_group_is_a_gap(tmp_path, kind, groups):
    groups = groups.format(argument=ARGUMENTS[kind])
    graph = source(
        tmp_path,
        f'resource "{kind}" "x" {{\n  publicly_accessible = false\n  {groups}\n}}\n',
    )

    assert types(graph) == {f"datastore:{kind}:x": NodeType.DATASTORE}
    assert edges(graph) == []
    assert gaps(graph) == [(DEFAULT, "x")]
    assert messages(graph) == [DEFAULT_MESSAGE]
    assert graph.coverage.status == "incomplete"
    assert {gap.file for gap in graph.coverage.gaps} == {"main.tf"}


@pytest.mark.parametrize("kind", sorted(ARGUMENTS))
def test_datastore_in_a_declared_group_is_not_in_the_default_one(tmp_path, kind):
    graph = source(
        tmp_path,
        GROUPS
        + f'resource "{kind}" "x" {{\n  publicly_accessible = false\n'
        + f"  {ARGUMENTS[kind]} = [aws_security_group.a.id]\n}}\n",
    )

    assert edges(graph) == [("boundary:a", f"datastore:{kind}:x", None)]
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", sorted(ARGUMENTS))
def test_group_that_does_not_resolve_is_not_the_default_one(tmp_path, kind):
    graph = source(
        tmp_path,
        f'resource "{kind}" "x" {{\n  publicly_accessible = false\n'
        f"  {ARGUMENTS[kind]} = [var.group]\n}}\n",
    )

    assert gaps(graph) == [(UNRESOLVED, "x")]


@pytest.mark.parametrize("kind", INSTANCES)
def test_instance_of_a_cluster_names_no_group_of_its_own(tmp_path, kind):
    graph = source(
        tmp_path,
        f'resource "{kind}" "x" {{\n  cluster_identifier = "c"\n'
        "  vpc_security_group_ids = [var.group]\n}\n",
    )

    assert types(graph) == {f"datastore:{kind}:x": NodeType.DATASTORE}
    assert edges(graph) == []
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


def test_cache_cluster_of_a_replication_group_is_in_its_groups(tmp_path):
    graph = source(
        tmp_path,
        GROUPS + """
        resource "aws_elasticache_replication_group" "g" {
          security_group_ids = [aws_security_group.a.id]
        }
        resource "aws_elasticache_cluster" "replica" {
          cluster_id           = "replica"
          replication_group_id = aws_elasticache_replication_group.g.id
        }
        """,
    )

    assert edges(graph) == [
        ("boundary:a", "datastore:aws_elasticache_replication_group:g", None)
    ]
    assert gaps(graph) == []


@pytest.mark.parametrize("value", ["null", '""'])
def test_cache_cluster_of_no_replication_group_is_a_gap(tmp_path, value):
    graph = source(
        tmp_path,
        f'resource "aws_elasticache_cluster" "x" {{\n  replication_group_id = {value}\n}}\n',
    )

    assert gaps(graph) == [(DEFAULT, "x")]


@pytest.mark.parametrize(
    "kind",
    sorted(set(ARGUMENTS) - {"aws_elasticache_cluster"}),
)
def test_membership_of_a_replication_group_is_read_for_a_cache_cluster_only(
    tmp_path, kind
):
    graph = source(
        tmp_path,
        f'resource "{kind}" "x" {{\n  publicly_accessible = false\n'
        '  replication_group_id = "g"\n}\n',
    )

    assert gaps(graph) == [(DEFAULT, "x")]


def test_groups_by_name_are_unresolved_and_not_the_default_group(tmp_path):
    graph = source(
        tmp_path,
        'resource "aws_elasticache_replication_group" "x" {\n'
        '  security_group_names = ["cache"]\n}\n',
    )

    assert gaps(graph) == [(UNRESOLVED, "x")]


def test_require_complete_refuses_a_datastore_that_names_no_group(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.tf").write_bytes(
        b'resource "aws_db_instance" "ledger" {\n  identifier = "ledger"\n}\n'
    )

    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--path",
            str(tmp_path / "src"),
            "--out",
            str(tmp_path / "out"),
            "--require-complete",
        ],
    )

    assert result.exit_code == 1
    assert "Scan coverage: incomplete (1 inputs, 1 gaps)" in result.output
    written = json.loads((tmp_path / "out" / "boundaries.json").read_text("utf-8"))
    assert [gap["code"] for gap in written["coverage"]["gaps"]] == [DEFAULT]


# Plan mode.


def planned(kind, values, name="x"):
    return {
        "address": f"{kind}.{name}",
        "mode": "managed",
        "type": kind,
        "name": name,
        "values": values,
    }


def plan(tmp_path, resources, change=None):
    document = {
        "format_version": "1.2",
        "complete": True,
        "planned_values": {"root_module": {"resources": resources}},
        "resource_changes": [
            {
                "address": resource["address"],
                "change": {"actions": ["create"], **(change or {})},
            }
            for resource in resources
        ],
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return parse_terraform_plan(path)


def group(name, provider_id):
    return planned(
        "aws_security_group", {"id": provider_id, "ingress": [], "egress": []}, name
    )


A = group("a", "sg-1")
B = group("b", "sg-2")


@pytest.mark.parametrize("kind", DOMAINS)
def test_plan_domain_without_vpc_options_is_public(tmp_path, kind):
    graph = plan(tmp_path, [planned(kind, {"vpc_options": []})])

    assert types(graph) == {
        f"datastore:{kind}:x": NodeType.DATASTORE,
        "endpoint:public": NodeType.ENDPOINT,
    }
    assert edges(graph) == [("endpoint:public", f"datastore:{kind}:x", "public")]
    (edge,) = graph.edges
    assert edge.exposure.basis == "Terraform domain without vpc_options"
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


@pytest.mark.parametrize("kind", DOMAINS)
def test_plan_domain_in_a_vpc_is_related_to_its_groups(tmp_path, kind):
    values = {
        "vpc_options": [
            {"subnet_ids": ["subnet-1"], "security_group_ids": ["sg-2", "sg-1", "sg-2"]}
        ]
    }
    # What a plan marks for a domain that is created in a VPC.
    change = {
        "after_unknown": {
            "arn": True,
            "vpc_options": [
                {
                    "availability_zones": True,
                    "security_group_ids": [False, False, False],
                    "subnet_ids": [False],
                    "vpc_id": True,
                }
            ],
        },
        "after_sensitive": {
            "vpc_options": [{"security_group_ids": [False], "subnet_ids": [False]}]
        },
    }

    graph = plan(tmp_path, [A, B, planned(kind, values)], change)

    assert edges(graph) == [
        ("boundary:a", f"datastore:{kind}:x", None),
        ("boundary:b", f"datastore:{kind}:x", None),
    ]
    assert "endpoint:public" not in types(graph)
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", DOMAINS)
def test_plan_group_of_a_domain_that_is_not_in_the_plan_is_a_gap(tmp_path, kind):
    values = {"vpc_options": [{"security_group_ids": ["sg-1", "sg-9"]}]}

    graph = plan(tmp_path, [A, planned(kind, values)])

    assert edges(graph) == [("boundary:a", f"datastore:{kind}:x", None)]
    assert gaps(graph) == [(UNRESOLVED, f"{kind}.x")]


@pytest.mark.parametrize("kind", DOMAINS)
@pytest.mark.parametrize("values", [{}, {"vpc_options": None}], ids=["unset", "null"])
def test_plan_domain_whose_block_is_absent_has_unknown_exposure(tmp_path, kind, values):
    graph = plan(tmp_path, [planned(kind, values)])

    assert edges(graph) == [("endpoint:public", f"datastore:{kind}:x", "unknown")]
    (edge,) = graph.edges
    assert edge.exposure.basis == "Terraform vpc_options unresolved"
    assert gaps(graph) == [(UNAVAILABLE, f"{kind}.x")]
    assert messages(graph) == ["Planned field vpc_options is absent"]


@pytest.mark.parametrize("kind", DOMAINS)
@pytest.mark.parametrize("mask", ["after_unknown", "after_sensitive"])
@pytest.mark.parametrize("marks", [{"vpc_options": True}, True], ids=["block", "all"])
@pytest.mark.parametrize(
    "values", [{}, {"vpc_options": []}, {"vpc_options": [{"security_group_ids": []}]}]
)
def test_plan_domain_whose_block_is_unknown_has_unknown_exposure(
    tmp_path, kind, mask, marks, values
):
    graph = plan(tmp_path, [planned(kind, values)], {mask: marks})

    assert edges(graph) == [("endpoint:public", f"datastore:{kind}:x", "unknown")]
    assert gaps(graph) == [(UNAVAILABLE, f"{kind}.x")]
    assert messages(graph) == ["Planned field vpc_options is unknown or sensitive"]


@pytest.mark.parametrize("kind", DOMAINS)
@pytest.mark.parametrize(
    "block",
    ["x", 1, {"security_group_ids": ["sg-1"]}, ["x"], [None], [{}, "x"]],
    ids=["string", "number", "object", "strings", "null entry", "block and string"],
)
def test_plan_block_of_a_domain_that_is_no_list_of_blocks(tmp_path, kind, block):
    graph = plan(tmp_path, [A, planned(kind, {"vpc_options": block})])

    assert edges(graph) == [("endpoint:public", f"datastore:{kind}:x", "unknown")]
    assert gaps(graph) == [(UNMODELED, f"{kind}.x")]
    assert messages(graph) == ["Planned field vpc_options is not a list of blocks"]


@pytest.mark.parametrize("kind", DOMAINS)
@pytest.mark.parametrize(
    "marks",
    [[{"security_group_ids": True}], [{"security_group_ids": [False, True]}], [True]],
    ids=["field", "entry", "block"],
)
def test_plan_groups_of_a_domain_that_are_unknown_are_a_gap(tmp_path, kind, marks):
    values = {"vpc_options": [{"subnet_ids": ["subnet-1"]}]}

    graph = plan(
        tmp_path, [A, planned(kind, values)], {"after_unknown": {"vpc_options": marks}}
    )

    assert edges(graph) == []
    assert gaps(graph) == [(UNAVAILABLE, f"{kind}.x")]
    assert messages(graph) == [
        "Planned field vpc_options.security_group_ids is unknown or sensitive"
    ]


@pytest.mark.parametrize("kind", DOMAINS)
@pytest.mark.parametrize("groups", ["sg-1", [1], {"sg-1": True}, [["sg-1"]]])
def test_plan_groups_of_a_domain_that_are_no_list_of_ids(tmp_path, kind, groups):
    values = {"vpc_options": [{"security_group_ids": groups}]}

    graph = plan(tmp_path, [A, planned(kind, values)])

    assert edges(graph) == []
    assert gaps(graph) == [(UNMODELED, f"{kind}.x")]
    assert messages(graph) == [
        "Planned field vpc_options.security_group_ids is not a list of IDs"
    ]


@pytest.mark.parametrize("kind", DOMAINS)
def test_plan_marks_of_one_block_do_not_hide_another(tmp_path, kind):
    values = {"vpc_options": [{"security_group_ids": ["sg-1"]}, {}]}
    change = {"after_unknown": {"vpc_options": [{}, {"security_group_ids": True}]}}

    graph = plan(tmp_path, [A, planned(kind, values)], change)

    assert edges(graph) == [("boundary:a", f"datastore:{kind}:x", None)]
    assert gaps(graph) == [(UNAVAILABLE, f"{kind}.x")]


@pytest.mark.parametrize("kind", DOMAINS)
def test_plan_marks_for_fewer_blocks_than_planned_are_read(tmp_path, kind):
    values = {
        "vpc_options": [
            {"security_group_ids": ["sg-1"]},
            {"security_group_ids": ["sg-2"]},
        ]
    }
    change = {"after_unknown": {"vpc_options": [{"vpc_id": True}]}}

    graph = plan(tmp_path, [A, B, planned(kind, values)], change)

    assert edges(graph) == [
        ("boundary:a", f"datastore:{kind}:x", None),
        ("boundary:b", f"datastore:{kind}:x", None),
    ]
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", DOMAINS)
@pytest.mark.parametrize(
    "block",
    [{}, {"security_group_ids": None}, {"security_group_ids": []}],
    ids=["unset", "null", "empty"],
)
def test_plan_domain_in_a_vpc_that_names_no_group_is_a_gap(tmp_path, kind, block):
    graph = plan(tmp_path, [planned(kind, {"vpc_options": [block]})])

    assert edges(graph) == []
    assert gaps(graph) == [(DEFAULT, f"{kind}.x")]
    assert messages(graph) == [DEFAULT_MESSAGE]


@pytest.mark.parametrize("kind", DOMAINS)
def test_plan_groups_at_the_top_of_a_domain_are_not_read(tmp_path, kind):
    values = {"vpc_options": [], "security_group_ids": ["sg-1"]}

    graph = plan(tmp_path, [A, planned(kind, values)])

    assert edges(graph) == [("endpoint:public", f"datastore:{kind}:x", "public")]
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", sorted(ARGUMENTS))
@pytest.mark.parametrize(
    "groups",
    [{}, {"{argument}": None}, {"{argument}": []}],
    ids=["unset", "null", "empty"],
)
def test_plan_datastore_that_names_no_group_is_a_gap(tmp_path, kind, groups):
    values = {"publicly_accessible": False}
    values.update({key.format(argument=ARGUMENTS[kind]): groups[key] for key in groups})

    graph = plan(tmp_path, [planned(kind, values)])

    assert edges(graph) == []
    assert gaps(graph) == [(DEFAULT, f"{kind}.x")]
    assert messages(graph) == [DEFAULT_MESSAGE]


@pytest.mark.parametrize("kind", sorted(ARGUMENTS))
def test_plan_datastore_in_a_group_of_the_plan_is_not_in_the_default_one(
    tmp_path, kind
):
    values = {"publicly_accessible": False, ARGUMENTS[kind]: ["sg-1"]}

    graph = plan(tmp_path, [A, planned(kind, values)])

    assert edges(graph) == [("boundary:a", f"datastore:{kind}:x", None)]
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", sorted(ARGUMENTS))
def test_plan_groups_that_are_unknown_are_not_the_default_group(tmp_path, kind):
    graph = plan(
        tmp_path,
        [planned(kind, {"publicly_accessible": False})],
        {"after_unknown": {ARGUMENTS[kind]: True}},
    )

    assert gaps(graph) == [(UNAVAILABLE, f"{kind}.x")]


@pytest.mark.parametrize("kind", sorted(ARGUMENTS))
def test_plan_groups_that_are_no_list_are_not_the_default_group(tmp_path, kind):
    graph = plan(
        tmp_path, [planned(kind, {"publicly_accessible": False, ARGUMENTS[kind]: 1})]
    )

    assert gaps(graph) == [(UNMODELED, f"{kind}.x")]


@pytest.mark.parametrize("kind", INSTANCES)
def test_plan_instance_of_a_cluster_names_no_group_of_its_own(tmp_path, kind):
    graph = plan(tmp_path, [planned(kind, {"publicly_accessible": False})])

    assert types(graph) == {f"datastore:{kind}:x": NodeType.DATASTORE}
    assert gaps(graph) == []


def test_plan_cache_cluster_of_a_replication_group_is_in_its_groups(tmp_path):
    graph = plan(
        tmp_path,
        [planned("aws_elasticache_cluster", {"replication_group_id": "g"})],
    )

    assert gaps(graph) == []


@pytest.mark.parametrize("value", [None, ""])
def test_plan_cache_cluster_of_no_replication_group_is_a_gap(tmp_path, value):
    graph = plan(
        tmp_path,
        [planned("aws_elasticache_cluster", {"replication_group_id": value})],
    )

    assert gaps(graph) == [(DEFAULT, "aws_elasticache_cluster.x")]


def test_plan_groups_by_name_are_unresolved_and_not_the_default_group(tmp_path):
    kind = "aws_elasticache_replication_group"

    graph = plan(tmp_path, [planned(kind, {"security_group_names": ["cache"]})])

    assert gaps(graph) == [(UNRESOLVED, f"{kind}.x")]


# The lists of types, and the documentation.


def test_datastore_types_are_the_documented_ones():
    assert sorted(DATASTORE_TYPES) == sorted(
        [*ARGUMENTS, *INSTANCES, *DOMAINS, *BLOCKS, *UNGROUPED]
    )
    assert set(DATASTORE_TYPES) <= SOURCE_TYPES
    assert set(DATASTORE_TYPES) <= PLAN_TYPES


def test_evaluated_type_is_not_also_listed_as_a_gap():
    assert AWS_ACCESS_TYPES.isdisjoint(SOURCE_TYPES | PLAN_TYPES)


def test_documentation_names_every_type_and_the_new_gap():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    table = readme[readme.index("| Type | Security groups | Public access |") :]
    table = table[: table.index("\n\n")]
    scope = readme[readme.index("## Current Scope") : readme.index("## Quickstart")]

    for kind in DATASTORE_TYPES:
        assert f"\n| `{kind}` |" in table, kind
        assert f"`{kind}`" in scope, kind
    assert table.count("\n") == len(DATASTORE_TYPES) + 1
    assert DEFAULT in readme
    assert "BoundaryDiff/issues/40)" not in readme
    assert "BoundaryDiff/issues/70)" not in readme
    assert "BoundaryDiff/issues/85)" not in readme
    for kind in (
        "aws_rds_global_cluster",
        "aws_docdb_global_cluster",
        "aws_neptune_global_cluster",
        "aws_memorydb_multi_region_cluster",
        "aws_elasticache_global_replication_group",
        "aws_opensearchserverless_collection",
    ):
        assert kind not in DATASTORE_TYPES
        assert f"`{kind}`" in readme, kind
    formats = (ROOT / "docs" / "formats.md").read_text(encoding="utf-8")
    assert f"| `{DEFAULT}` |" in formats
