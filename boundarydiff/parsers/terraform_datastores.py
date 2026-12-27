"""Terraform datastores that are reached over the network.

A datastore is in security groups, which decide what reaches it, and some
types can be given a public address. Both are read here for source mode and
plan mode. A datastore that is reached through IAM alone, such as a bucket or
a table, has neither and is not typed.

A datastore that names no security group is in the default group of its VPC.
That group is not part of a scan, so what reaches the datastore is not known
and the datastore is a coverage gap.
"""

from dataclasses import dataclass
from typing import Any, Dict, List

from boundarydiff.model.boundary import (
    Admits,
    Edge,
    EdgeType,
    Evidence,
    Exposure,
    ExposureState,
    Node,
    NodeType,
)


@dataclass(frozen=True)
class DatastoreType:
    # The argument that lists the security groups, if the type has one.
    groups: str | None = None
    # Whether the type has a publicly_accessible argument.
    public: bool = False
    # Whether the type also takes security groups by name, which no scan
    # can match to a declared group.
    group_names: bool = False
    # The nested block that holds the security groups, where they are not an
    # argument of the resource itself. A resource without the block is
    # outside a VPC, and its endpoint is on the internet.
    block: str | None = None
    # The argument that makes the resource a member of another datastore,
    # whose security groups it is then in.
    member_of: str | None = None


DATASTORE_TYPES: Dict[str, DatastoreType] = {
    "aws_db_instance": DatastoreType("vpc_security_group_ids", True),
    "aws_rds_cluster": DatastoreType("vpc_security_group_ids", True),
    # An instance of a cluster is in the security groups of its cluster.
    "aws_rds_cluster_instance": DatastoreType(None, True),
    "aws_redshift_cluster": DatastoreType("vpc_security_group_ids", True),
    "aws_elasticache_cluster": DatastoreType(
        "security_group_ids", member_of="replication_group_id"
    ),
    "aws_elasticache_replication_group": DatastoreType(
        "security_group_ids", group_names=True
    ),
    "aws_docdb_cluster": DatastoreType("vpc_security_group_ids"),
    "aws_docdb_cluster_instance": DatastoreType(),
    "aws_neptune_cluster": DatastoreType("vpc_security_group_ids"),
    "aws_neptune_cluster_instance": DatastoreType(None, True),
    "aws_memorydb_cluster": DatastoreType("security_group_ids"),
    # A domain outside a VPC is public, and domain_access reads from its
    # access policy who is let in.
    "aws_elasticsearch_domain": DatastoreType(
        "security_group_ids", block="vpc_options"
    ),
    "aws_opensearch_domain": DatastoreType("security_group_ids", block="vpc_options"),
}
PUBLIC_ARGUMENT = "publicly_accessible"
GROUP_NAMES_ARGUMENT = "security_group_names"
# risk.py reads a boundary with this kind of relationship to a datastore as
# the boundary around it.
IN_GROUP = "Datastore is in security group"
PUBLIC_BASIS = "Terraform publicly_accessible true"
DEFAULT_PUBLIC_BASIS = "Terraform publicly_accessible default without a DB subnet group"
UNRESOLVED_BASIS = "Terraform publicly_accessible unresolved"
OUTSIDE_VPC_BASIS = "Terraform domain without vpc_options"
BLOCK_UNRESOLVED_BASIS = "Terraform vpc_options unresolved"
POLICY_UNRESOLVED_BASIS = "Terraform domain access policy unresolved"
PUBLIC_REASON = "Datastore is publicly accessible"
# The reason of a relationship is part of what identifies it, so a policy
# that starts to let everyone in gives a new relationship.
ADMITS_REASONS = {
    Admits.ADDRESSES: "Datastore endpoint is public and admits listed addresses alone",
    Admits.PRINCIPALS: "Datastore endpoint is public and admits IAM principals alone",
}
DEFAULT_GROUP = "terraform.datastore_security_group_default"
DEFAULT_GROUP_MESSAGE = (
    "This datastore names no security group, so it is in the default "
    "security group of its VPC, whose rules are outside the scan"
)
NOT_LITERAL = "Datastore publicly_accessible argument is not a literal boolean"
DEFAULT_UNRESOLVED = (
    "Datastore publicly_accessible argument is not set, and its default "
    "depends on arguments that are not literals"
)
VERSION_DEFAULT = (
    "Datastore publicly_accessible argument is not set, and its default "
    "depends on the provider version"
)


def is_aurora(engine: Any) -> bool:
    """Whether a cluster is an Aurora cluster, whose instances hold its access."""
    return isinstance(engine, str) and engine.startswith("aurora")


def _literal(value: Any) -> bool:
    return isinstance(value, str) and "${" not in value


def declared_public_access(
    resource_type: str, resource: Dict[str, Any], own_subnet_group: bool
) -> tuple[ExposureState | None, str]:
    """Read public access from source: the state, and its basis or gap message.

    No state means that the datastore is not publicly accessible. An unset
    argument is the provider default, and where the default cannot be told
    from the source the state is unknown, so that a policy can refuse it.
    own_subnet_group says that db_subnet_group_name refers to a declared
    subnet group, which is never the default one.
    """
    value = resource.get(PUBLIC_ARGUMENT)
    if value is True:
        return ExposureState.PUBLIC, PUBLIC_BASIS
    if value is False:
        return None, ""
    if value is not None:
        return ExposureState.UNKNOWN, NOT_LITERAL
    if resource_type == "aws_redshift_cluster":
        # True before provider version 6 and false from it.
        return ExposureState.UNKNOWN, VERSION_DEFAULT
    if resource_type != "aws_rds_cluster":
        return None, ""

    engine = resource.get("engine")
    if is_aurora(engine):
        return None, ""
    # A Multi-AZ DB cluster is public by default unless it is in a subnet
    # group other than the default one.
    subnet_group = resource.get("db_subnet_group_name")
    if own_subnet_group or (
        _literal(subnet_group) and subnet_group not in ("", "default")
    ):
        return None, ""
    if subnet_group is None or _literal(subnet_group):
        if _literal(engine):
            return ExposureState.PUBLIC, DEFAULT_PUBLIC_BASIS
    return ExposureState.UNKNOWN, DEFAULT_UNRESOLVED


def in_default_group(kind: DatastoreType, values: Dict[str, Any]) -> bool:
    """Whether a datastore that lists no security group is in the default one."""
    return kind.groups is not None and not (
        kind.member_of and values.get(kind.member_of)
    )


def membership_edge(group_node_id: str, node_id: str, evidence: List[Evidence]) -> Edge:
    """Relate a security group to a datastore that is in it."""
    return Edge(
        from_node=group_node_id,
        to_node=node_id,
        type=EdgeType.CROSSES_BOUNDARY,
        evidence=evidence,
        reason=IN_GROUP,
    )


def public_access_edge(
    node_id: str,
    state: ExposureState,
    basis: str,
    evidence: List[Evidence],
    nodes_by_id: Dict[str, Node],
    unresolved: str = UNRESOLVED_BASIS,
    admits: Admits | None = None,
) -> Edge:
    """Relate the internet to a datastore whose public access is on or unknown.

    admits is who the access policy of a public datastore lets in, where it
    has one that was evaluated.
    """
    nodes_by_id.setdefault(
        "endpoint:public", Node("endpoint:public", NodeType.ENDPOINT, "public", {})
    )
    public = state == ExposureState.PUBLIC
    return Edge(
        from_node="endpoint:public",
        to_node=node_id,
        type=EdgeType.CROSSES_BOUNDARY,
        evidence=evidence,
        reason=(
            ADMITS_REASONS.get(admits, PUBLIC_REASON)
            if public
            else "Datastore public access is unresolved"
        ),
        exposure=Exposure(state, basis if public else unresolved),
        admits=admits if public else None,
    )
