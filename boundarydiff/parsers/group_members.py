"""What is in a security group besides a datastore.

An instance with a public address in a group that is open to the internet is
reached from there. The rule stands on the group and the address on the
instance, so neither shows it alone.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from boundarydiff.model.boundary import (
    Edge,
    EdgeType,
    Evidence,
    Exposure,
    ExposureState,
    NetworkRule,
)

ADDRESS_ARGUMENT = "associate_public_ip_address"
UNRESOLVED = "terraform.workload_security_group_unresolved"
UNRESOLVED_MESSAGE = (
    "A security group of this resource is not declared in the scanned input, "
    "so rules into it are not related to the resource"
)
IN_GROUP = "Resource is in security group"
# How the arguments of each type that name its groups are nested: a block, or
# "" for the resource itself, and the arguments.
GROUPS_OF = {
    "aws_alb": ("", ("security_groups",)),
    "aws_instance": ("", ("vpc_security_group_ids", "security_groups")),
    "aws_lambda_function": ("vpc_config", ("security_group_ids",)),
    "aws_lb": ("", ("security_groups",)),
}


@dataclass(frozen=True)
class Member:
    node_id: str
    evidence: Evidence
    groups: tuple[str, ...]
    # Whether an instance has a public address, None where that is not known.
    # False for any other resource, which the internet does not reach by
    # its groups.
    public_address: bool | None


def address_metadata(given: Any) -> dict[str, str]:
    """What the node of an instance records of its address."""
    if given is None or given is False:
        return {}
    return {"public_address": "public" if given is True else "unknown"}


def has_address(given: Any) -> bool | None:
    # The subnet decides where the argument is not given.
    return given if isinstance(given, bool) else None


def member_edges(
    members: Iterable[Member],
    edges: Iterable[Edge],
    is_left_out: Callable[[Edge], bool] | None = None,
) -> list[Edge]:
    """Relate each member to its groups, and to the internet that its groups
    let in. edges has the relationships of the rules, and is_left_out says
    which of them only another value of a variable brings about."""
    opened = {
        edge.to_node
        for edge in edges
        if edge.exposure is not None
        and edge.exposure.state is ExposureState.PUBLIC
        and not (is_left_out and is_left_out(edge))
    }
    found = []
    for member in members:
        found.extend(
            Edge(
                from_node=group,
                to_node=member.node_id,
                type=EdgeType.CROSSES_BOUNDARY,
                evidence=[member.evidence],
                reason=IN_GROUP,
            )
            for group in member.groups
        )
        reached = sorted(opened.intersection(member.groups))
        if not reached or member.public_address is False:
            continue
        names = ", ".join(group.removeprefix("boundary:") for group in reached)
        known = member.public_address is True
        found.append(
            Edge(
                from_node="endpoint:public",
                to_node=member.node_id,
                type=EdgeType.CROSSES_BOUNDARY,
                evidence=[member.evidence],
                reason=f"In security groups open to the public internet: {names}",
                exposure=Exposure(
                    ExposureState.PUBLIC if known else ExposureState.UNKNOWN,
                    (
                        "EC2 instance has a public address"
                        if known
                        else "Public address of the EC2 instance not established"
                    ),
                ),
                network_rule=NetworkRule.INGRESS,
            )
        )
    return found
