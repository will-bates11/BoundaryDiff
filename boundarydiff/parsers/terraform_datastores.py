"""Terraform datastores that are reached over the network.

A datastore is in security groups, which decide what reaches it, and some
types can be given a public address. Both are read here for source mode and
plan mode. A datastore that is reached through IAM alone, such as a bucket or
a table, has neither and is not typed.

A message broker is typed here too: it holds the messages of its clients. So
is a file system, by what has its security groups, which for EFS and S3 Files
is the mount target in a subnet and not the file system behind it. So is a
proxy or a VPC endpoint in front of a datastore, because what reaches it
reaches the data.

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


def _same(value: Any, expected: str | bool) -> bool:
    # In Python 1 equals True, and a number is no boolean here.
    return type(value) is type(expected) and value == expected


@dataclass(frozen=True)
class PublicSetting:
    """A setting other than publicly_accessible that makes a datastore public."""

    # The nested blocks around the argument, and the argument itself.
    path: tuple[str, ...]
    # What the argument is called in the basis of an exposure.
    label: str
    public: str | bool
    private: str | bool
    # Whether AWS refuses the public value for a resource that it creates, so
    # that a value which is unknown until then is not the public one.
    refused_when_new: bool = False

    @property
    def field(self) -> str:
        return ".".join(self.path)

    @property
    def basis(self) -> str:
        value = "true" if self.public is True else self.public
        return f"Terraform {self.label} {value}"

    def is_public(self, value: Any) -> bool:
        return _same(value, self.public)

    def is_private(self, value: Any) -> bool:
        return _same(value, self.private)

    @property
    def unresolved(self) -> str:
        return f"Terraform {self.label} unresolved"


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
    # argument of the resource itself.
    block: str | None = None
    # Whether a resource without that block is outside a VPC, with its
    # endpoint on the internet.
    outside: bool = False
    # The argument that makes the resource a member of another datastore,
    # whose security groups it is then in.
    member_of: str | None = None
    # Whether a plan leaves an unset publicly_accessible null or unknown,
    # although its default is false.
    unplanned_default: bool = False
    setting: PublicSetting | None = None


DATASTORE_TYPES: Dict[str, DatastoreType] = {
    "aws_db_instance": DatastoreType("vpc_security_group_ids", True),
    "aws_rds_cluster": DatastoreType("vpc_security_group_ids", True),
    # An instance of a cluster is in the security groups of its cluster.
    "aws_rds_cluster_instance": DatastoreType(None, True, unplanned_default=True),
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
        "security_group_ids", block="vpc_options", outside=True
    ),
    "aws_opensearch_domain": DatastoreType(
        "security_group_ids", block="vpc_options", outside=True
    ),
    # A cache with a public connection type is in no VPC and no group.
    "aws_elasticache_serverless_cache": DatastoreType(
        "security_group_ids",
        setting=PublicSetting(("connection_type",), "connection_type", "public", "vpc"),
    ),
    "aws_docdbelastic_cluster": DatastoreType("vpc_security_group_ids"),
    "aws_dax_cluster": DatastoreType("security_group_ids"),
    "aws_redshiftserverless_workgroup": DatastoreType(
        "security_group_ids", True, unplanned_default=True
    ),
    "aws_timestreaminfluxdb_db_cluster": DatastoreType(
        "vpc_security_group_ids", True, unplanned_default=True
    ),
    "aws_timestreaminfluxdb_db_instance": DatastoreType(
        "vpc_security_group_ids", True, unplanned_default=True
    ),
    "aws_mq_broker": DatastoreType("security_groups", True),
    "aws_msk_cluster": DatastoreType(
        "security_groups",
        block="broker_node_group_info",
        setting=PublicSetting(
            (
                "broker_node_group_info",
                "connectivity_info",
                "public_access",
                "type",
            ),
            "public_access type",
            "SERVICE_PROVIDED_EIPS",
            "DISABLED",
            refused_when_new=True,
        ),
    ),
    "aws_msk_serverless_cluster": DatastoreType(
        "security_group_ids", block="vpc_config"
    ),
    # In the security groups of its cluster.
    "aws_rds_shard_group": DatastoreType(None, True),
    # Lightsail has no security groups.
    "aws_lightsail_database": DatastoreType(None, True),
    # Reached from a VPC through its private graph endpoints.
    "aws_neptunegraph_graph": DatastoreType(
        setting=PublicSetting(
            ("public_connectivity",), "public_connectivity", True, False
        ),
    ),
    # File systems, and the clusters of a kdb database.
    "aws_efs_mount_target": DatastoreType("security_groups"),
    "aws_finspace_kx_cluster": DatastoreType(
        "security_group_ids", block="vpc_configuration"
    ),
    "aws_fsx_file_cache": DatastoreType("security_group_ids"),
    "aws_fsx_lustre_file_system": DatastoreType("security_group_ids"),
    "aws_fsx_ontap_file_system": DatastoreType("security_group_ids"),
    "aws_fsx_openzfs_file_system": DatastoreType("security_group_ids"),
    "aws_fsx_windows_file_system": DatastoreType("security_group_ids"),
    "aws_s3files_mount_target": DatastoreType("security_groups"),
    # Proxies and VPC endpoints in front of a datastore.
    "aws_db_proxy": DatastoreType("vpc_security_group_ids"),
    "aws_db_proxy_endpoint": DatastoreType("vpc_security_group_ids"),
    "aws_elasticsearch_vpc_endpoint": DatastoreType(
        "security_group_ids", block="vpc_options"
    ),
    "aws_msk_vpc_connection": DatastoreType("security_groups"),
    "aws_neptunegraph_private_graph_endpoint": DatastoreType("vpc_security_group_ids"),
    "aws_opensearch_vpc_endpoint": DatastoreType(
        "security_group_ids", block="vpc_options"
    ),
    "aws_opensearchserverless_vpc_endpoint": DatastoreType("security_group_ids"),
    "aws_redshift_endpoint_access": DatastoreType("vpc_security_group_ids"),
    "aws_redshiftserverless_endpoint_access": DatastoreType("vpc_security_group_ids"),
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
LOGIN_UNRESOLVED_BASIS = "Terraform domain advanced_security_options unresolved"
PUBLIC_REASON = "Datastore is publicly accessible"
LOGIN_REASON = "Datastore endpoint is public and admits authenticated users alone"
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

VPC_DEFAULT = (
    "Datastore publicly_accessible argument is not set, and its default "
    "depends on the VPC of the cluster"
)


def is_aurora(engine: Any) -> bool:
    """Whether a cluster is an Aurora cluster, whose instances hold its access."""
    return isinstance(engine, str) and engine.startswith("aurora")


def _literal(value: Any) -> bool:
    return isinstance(value, str) and "${" not in value


def _listed(value: Any) -> List[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def is_generated(holder: Dict[str, Any], block: str) -> bool:
    """Whether a dynamic block generates blocks of this name in a holder."""
    return any(
        isinstance(entry, dict) and block in entry
        for entry in _listed(holder.get("dynamic"))
    )


def setting_values(holder: Dict[str, Any], path: tuple[str, ...]) -> List[Any]:
    """Every value written at a path of nested blocks.

    None stands for a value that cannot be read, and an argument that is not
    set gives no value.
    """
    name, *inner = path
    written = _listed(holder.get(name))
    if not inner:
        # A list is no value of the argument, whatever it holds.
        return [] if holder.get(name) is None else [holder[name]]
    values: List[Any] = [None] if is_generated(holder, name) else []
    for block in written:
        if isinstance(block, dict):
            values.extend(setting_values(block, tuple(inner)))
        else:
            values.append(None)
    return values


def declared_setting(
    setting: PublicSetting, resource: Dict[str, Any]
) -> tuple[ExposureState | None, str]:
    """Read a public setting from source: the state, and its basis or message."""
    values = setting_values(resource, setting.path)
    if any(setting.is_public(value) for value in values):
        return ExposureState.PUBLIC, setting.basis
    if all(setting.is_private(value) for value in values):
        return None, ""
    return (
        ExposureState.UNKNOWN,
        f"Datastore {setting.field} is not a literal that says whether it is public",
    )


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
    if resource_type == "aws_rds_shard_group":
        # AWS makes it public where the VPC has an internet gateway.
        return ExposureState.UNKNOWN, VPC_DEFAULT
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
    by_login: bool = False,
) -> Edge:
    """Relate the internet to a datastore whose public access is on or unknown.

    admits is who the access policy of a public datastore lets in, where it
    has one that was evaluated. by_login says that a login of the datastore
    keeps out everyone else, and not the policy.
    """
    nodes_by_id.setdefault(
        "endpoint:public", Node("endpoint:public", NodeType.ENDPOINT, "public", {})
    )
    public = state == ExposureState.PUBLIC
    admitted = LOGIN_REASON if by_login else ADMITS_REASONS.get(admits, PUBLIC_REASON)
    return Edge(
        from_node="endpoint:public",
        to_node=node_id,
        type=EdgeType.CROSSES_BOUNDARY,
        evidence=evidence,
        reason=admitted if public else "Datastore public access is unresolved",
        exposure=Exposure(state, basis if public else unresolved),
        admits=admits if public else None,
    )
