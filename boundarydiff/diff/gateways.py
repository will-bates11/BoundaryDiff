"""Whether a change opens a Gateway to more clients or to more publishers.

Metadata of an artifact is untrusted input. A record that is malformed counts
as open on the head side and as closed on the base side, so it cannot hide a
change.
"""

from typing import Any

from boundarydiff.model.boundary import Node

PREFIXES = ("endpoint:gateway:", "endpoint:listener_set:")
RANKS = {"private": 0, "unknown": 1, "public": 2}
OPEN = RANKS["public"]


def is_gateway(node: Node | None) -> bool:
    return node is not None and node.id.startswith(PREFIXES)


def is_public(node: Node) -> bool:
    return _exposure(node, OPEN) == OPEN


def _exposure(node: Node, otherwise: int) -> int:
    state = (node.metadata or {}).get("exposure")
    return RANKS.get(state, otherwise) if isinstance(state, str) else otherwise


def _takes(node: Node, otherwise: str) -> dict[tuple, set[str]]:
    """Where the routes and sets of listeners that a node takes can be, for
    each listener by its hostname, port, and protocol."""
    metadata = node.metadata or {}
    found: dict[tuple, set[str]] = {}
    sets = metadata.get("listener_sets_from", "none")
    found[()] = {sets if isinstance(sets, str) else otherwise}
    listeners = metadata.get("listeners")
    for entry in listeners if isinstance(listeners, list) else [None]:
        record: dict[str, Any] = entry if isinstance(entry, dict) else {}
        key = tuple(str(record.get(part)) for part in ("hostname", "port", "protocol"))
        source = record.get("routes_from")
        found.setdefault(key, set()).add(
            source if isinstance(source, str) else otherwise
        )
    return found


def reached_by_more(previous: Node | None, node: Node) -> bool:
    """Whether a Gateway may be reached from further away than before."""
    return previous is not None and _exposure(node, OPEN) > _exposure(previous, 0)


def takes_from_more(previous: Node | None, node: Node) -> bool:
    """Whether more namespaces than before can publish through a Gateway.

    Its own namespace is nothing that a Gateway opens to. A selector of
    labels that differs from the one before may take any namespace.
    """
    before = _takes(previous, "none") if previous is not None else {}
    for key, sources in _takes(node, "all").items():
        held = before.get(key, set())
        if any(
            source not in ("none", "same") and "all" not in held and source not in held
            for source in sources
        ):
            return True
    return False
