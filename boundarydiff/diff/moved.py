"""Compare a resource that got another address with what it was before."""

import re
from collections import Counter
from dataclasses import replace
from typing import Any

from boundarydiff.model.boundary import BoundaryGraph, Edge, Moved, Node

# A name within a text. What surrounds one there is not part of any.
WORD = re.compile(r"[^\s,()]+")


def applied(base: BoundaryGraph, head: BoundaryGraph) -> list[Moved]:
    """The moves of the head that this comparison follows.

    One counts only where the base has the old node alone and the head has the
    new one alone, and where no other move has one of the two. Anything else
    would compare a resource with one that it is not.
    """
    before = {node.id for node in base.nodes}
    after = {node.id for node in head.nodes}
    found = [
        item
        for item in head.moved
        if item.from_node in before - after and item.to_node in after - before
    ]
    old = Counter(item.from_node for item in found)
    new = Counter(item.to_node for item in found)
    return [item for item in found if old[item.from_node] == new[item.to_node] == 1]


def with_new_names(
    base: BoundaryGraph, head: BoundaryGraph, moves: list[Moved]
) -> BoundaryGraph:
    """The base with the IDs and the addresses that the head has."""
    if not moves:
        return base
    ids = {item.from_node: item.to_node for item in moves}
    names = {item.from_address: item.to_address for item in moves} | ids
    nodes = {node.id: node for node in head.nodes}

    def text(value: str) -> str:
        return names.get(value) or WORD.sub(
            lambda word: names.get(word[0], word[0]), value
        )

    def renamed(value: Any) -> Any:
        if isinstance(value, str):
            return text(value)
        if isinstance(value, dict):
            return {text(key): renamed(item) for key, item in value.items()}
        if isinstance(value, list):
            items = [renamed(item) for item in value]
            ordered = all(isinstance(item, str) for item in value)
            # A list that is kept in order is in the order of the new names.
            return sorted(items) if ordered and value == sorted(value) else items
        return value

    def node(item: Node) -> Node:
        name = item.name
        new = ids.get(item.id)
        if new and _is_label(name, item.id) and _is_label(nodes[new].name, new):
            name = nodes[new].name
        return replace(
            item, id=new or item.id, name=name, metadata=renamed(item.metadata)
        )

    def edge(item: Edge) -> Edge:
        return replace(
            item,
            from_node=ids.get(item.from_node, item.from_node),
            to_node=ids.get(item.to_node, item.to_node),
            from_boundary=renamed(item.from_boundary),
            to_boundary=renamed(item.to_boundary),
            reason=renamed(item.reason),
        )

    return replace(
        base,
        nodes=[node(item) for item in base.nodes],
        edges=[edge(item) for item in base.edges],
    )


def _is_label(name: str, node_id: str) -> bool:
    """Whether the name of a node is the label in its ID."""
    return node_id.endswith((f":{name}", f"/{name}"))
