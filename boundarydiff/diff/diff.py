from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from boundarydiff.diff.moved import applied, with_new_names
from boundarydiff.diff.traffic import covered_edges
from boundarydiff.model.boundary import (
    BoundaryGraph,
    Edge,
    EdgeType,
    Exposure,
    ExposureState,
    Moved,
    Node,
)
from boundarydiff.model.coverage import ScanCoverage
from boundarydiff.model.generator import Generator


@dataclass
class Diff:
    added_nodes: List[Node]
    removed_nodes: List[Node]
    added_edges: List[Edge]
    removed_edges: List[Edge]
    base_coverage: ScanCoverage | None = None
    head_coverage: ScanCoverage | None = None
    base_generator: Generator | None = None
    head_generator: Generator | None = None
    # The resources that are compared under the address that they have in the
    # head.
    moved: List[Moved] = field(default_factory=list)


def edge_key(
    edge: Edge,
) -> Tuple[
    str,
    str,
    EdgeType,
    Optional[str],
    Optional[str],
    Optional[str],
    Optional[Exposure],
    Tuple[str, ...],
]:
    return (
        edge.from_node,
        edge.to_node,
        edge.type,
        edge.from_boundary,
        edge.to_boundary,
        edge.reason,
        edge.exposure,
        edge.restrictions,
    )


def narrowed_edges(diff: "Diff") -> set:
    """The keys of the added relationships that let through no more than one
    or more that the change removes: it is the same but for its restrictions,
    all of which the added one has, and it is as open or public, or its ports
    and address ranges are within theirs."""

    def declared(edge: Edge) -> tuple:
        return edge_key(edge)[:6]

    removed: dict[tuple, list[Edge]] = {}
    for edge in diff.removed_edges:
        removed.setdefault(declared(edge), []).append(edge)
    covered = {
        edge_key(edge) for edge in covered_edges(diff.removed_edges, diff.added_edges)
    }
    return covered | {
        edge_key(edge)
        for edge in diff.added_edges
        if any(
            set(before.restrictions) <= set(edge.restrictions)
            and (
                before.exposure == edge.exposure
                or before.exposure is not None
                and edge.exposure is not None
                and before.exposure.state == ExposureState.PUBLIC != edge.exposure.state
            )
            for before in removed.get(declared(edge), ())
        )
    }


def compute_diff(base: BoundaryGraph, head: BoundaryGraph) -> Diff:
    moved = applied(base, head)
    base = with_new_names(base, head, moved)
    base_nodes = {node.id: node for node in base.nodes}
    head_nodes = {node.id: node for node in head.nodes}
    base_edges = {edge_key(edge) for edge in base.edges}
    head_edges = {edge_key(edge) for edge in head.edges}

    # Existing artifact readers already understand remove/add pairs.
    return Diff(
        [node for node in head.nodes if node != base_nodes.get(node.id)],
        [node for node in base.nodes if node != head_nodes.get(node.id)],
        [edge for edge in head.edges if edge_key(edge) not in base_edges],
        [edge for edge in base.edges if edge_key(edge) not in head_edges],
        base.coverage,
        head.coverage,
        base.generator,
        head.generator,
        moved,
    )
