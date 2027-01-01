"""Whether a relationship lets through only what others let through before.

A rule of a security group and a Service record their ports, and the address
ranges that they admit or reach, so a rule that is closed from every port to
one can be told from a new way in. Artifacts are untrusted input: a part that
cannot be read covers nothing and is covered by nothing, and a comparison
that takes too long ends as one that shows nothing.
"""

from collections.abc import Iterable
from ipaddress import IPv4Network, IPv6Network, ip_network

from boundarydiff.diff.network_peers import _port_covers
from boundarydiff.model.boundary import (
    ALL_TRAFFIC,
    Edge,
    ExposureState,
    NetworkRule,
)

# Pairs of a range and a port that are compared for one diff.
MAX_STEPS = 500_000
OPENNESS = {
    ExposureState.PRIVATE: 0,
    ExposureState.UNKNOWN: 1,
    ExposureState.PUBLIC: 2,
}

Network = IPv4Network | IPv6Network


def _place(edge: Edge) -> tuple | None:
    """What two relationships have in common that are compared.

    The addresses are an end of the relationship, and a narrower range is
    another node, so that end is left out where the ranges are recorded.
    """
    if edge.traffic is None:
        return None
    ends = [edge.from_node, edge.to_node]
    if edge.traffic.ranges:
        ends[edge.network_rule is NetworkRule.EGRESS] = ""
    return (
        *ends,
        edge.type,
        edge.from_boundary,
        edge.to_boundary,
        edge.network_rule,
    )


def _networks(edge: Edge) -> list[Network | None]:
    """The ranges, and one None for a relationship without any."""
    return [ip_network(text) for text in edge.traffic.ranges] or [None]


def _as_open(before: Edge, edge: Edge) -> bool:
    """Whether the addresses of the first can be as far away as those of the
    second. Without ranges only the same exposure is known to be as open."""
    if before.exposure is None or edge.exposure is None or not edge.traffic.ranges:
        return before.exposure == edge.exposure
    return OPENNESS[edge.exposure.state] <= OPENNESS[before.exposure.state]


def _range_covers(wide: Network | None, narrow: Network | None) -> bool:
    if wide is None or narrow is None:
        return wide is narrow
    return wide.version == narrow.version and narrow.subnet_of(wide)


def covered_edges(removed: Iterable[Edge], added: Iterable[Edge]) -> list[Edge]:
    """The added relationships that let through nothing which the removed ones
    did not: each of their ranges and ports is within one of a removed one."""
    held: dict[tuple, list[tuple[Edge, list[Network | None]]]] = {}
    for edge in removed:
        place = _place(edge)
        if place is None:
            continue
        try:
            held.setdefault(place, []).append((edge, _networks(edge)))
        except ValueError:
            continue
    left = MAX_STEPS
    covered = []
    for edge in added:
        place = _place(edge)
        if place not in held:
            continue
        try:
            networks = _networks(edge)
        except ValueError:
            continue
        before = [
            (network, port)
            for item, found in held[place]
            if _as_open(item, edge) and set(item.restrictions) <= set(edge.restrictions)
            for network in found
            for port in item.traffic.ports
        ]
        left -= len(networks) * len(edge.traffic.ports) * len(before)
        if left < 0:
            break
        if all(
            any(
                (outer == ALL_TRAFFIC or _port_covers(outer, port))
                and _range_covers(wide, network)
                for wide, outer in before
            )
            for network in networks
            for port in edge.traffic.ports
        ):
            covered.append(edge)
    return covered
