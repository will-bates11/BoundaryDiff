"""Proxies and endpoints of a datastore, and which datastore is behind each.

What reaches a proxy or an endpoint reaches the data behind it, so each is a
datastore node of its own, and here it is related to the one that it is in
front of. A proxy names its database in a resource of its own, the target.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from boundarydiff.model.boundary import Edge, EdgeType, Evidence

PROXY = "aws_db_proxy"
PROXY_TARGET = "aws_db_proxy_target"
BEHIND = "Datastore is behind this proxy or endpoint"
UNRESOLVED = "terraform.datastore_behind_unresolved"
NOT_FOUND = (
    "The proxy or the datastore that this resource names is not known, so the "
    "two are not related"
)
NO_TARGET = "No target of this proxy is known, so it is related to no datastore"


@dataclass(frozen=True)
class Named:
    """An argument that names a datastore."""

    argument: str
    resource_type: str
    # The argument of that datastore which holds the name.
    name_argument: str

    @property
    def attributes(self) -> frozenset[str]:
        return frozenset({"arn", "id", self.name_argument})


# The argument that names the proxy.
OF_PROXY = Named("db_proxy_name", PROXY, "name")
# Type -> the arguments that name what is behind it, of which one is set.
BEHIND_OF = {
    "aws_db_proxy_endpoint": (OF_PROXY,),
    PROXY_TARGET: (
        Named("db_instance_identifier", "aws_db_instance", "identifier"),
        Named("db_cluster_identifier", "aws_rds_cluster", "cluster_identifier"),
    ),
    "aws_redshift_endpoint_access": (
        Named("cluster_identifier", "aws_redshift_cluster", "cluster_identifier"),
    ),
    "aws_redshiftserverless_endpoint_access": (
        Named("workgroup_name", "aws_redshiftserverless_workgroup", "workgroup_name"),
    ),
}
# Type -> the argument that holds the name by which another resource names it.
NAME_ARGUMENTS = {
    named.resource_type: named.name_argument
    for listed in BEHIND_OF.values()
    for named in listed
}


def named_arguments(resource_type: str) -> tuple[Named, ...]:
    """The arguments of a front that name a datastore."""
    first = (OF_PROXY,) if resource_type == PROXY_TARGET else ()
    return first + BEHIND_OF[resource_type]


@dataclass(frozen=True)
class Front:
    """A resource that says what is behind a proxy or an endpoint."""

    resource_type: str
    # The node of an endpoint, and none for the target of a proxy.
    node_id: str
    evidence: list[Evidence]
    # What a gap is recorded for, as the parser names it.
    owner: Any
    # Argument -> the value that is written for it.
    values: dict[str, Any] = field(default_factory=dict)


def front_edges(
    fronts: Iterable[Front],
    proxies: Iterable[tuple[str, Any]],
    find: Callable[[Named, Any], str],
    record_gap: Callable[[Any, str, str], None],
) -> list[Edge]:
    """Relate each front to the datastore that is behind it.

    proxies holds the node and the owner of each proxy. find gives the node
    of the one datastore that a value names, or "".
    """
    edges = []
    named = set()
    for front in fronts:
        node_id = front.node_id
        if front.resource_type == PROXY_TARGET:
            node_id = find(OF_PROXY, front.values.get(OF_PROXY.argument))
            named.add(node_id)
        behind = [
            find(item, value)
            for item in BEHIND_OF[front.resource_type]
            if (value := front.values.get(item.argument)) not in (None, "")
        ]
        if not node_id or len(behind) != 1 or not behind[0]:
            record_gap(front.owner, UNRESOLVED, NOT_FOUND)
            continue
        edges.append(
            Edge(
                from_node=node_id,
                to_node=behind[0],
                type=EdgeType.CALLS,
                evidence=front.evidence,
                reason=BEHIND,
            )
        )
    for node_id, owner in proxies:
        if node_id not in named:
            record_gap(owner, UNRESOLVED, NO_TARGET)
    return edges
