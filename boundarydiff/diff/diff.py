from dataclasses import dataclass
from typing import List, Optional, Tuple

from boundarydiff.model.boundary import BoundaryGraph, Edge, EdgeType, Exposure, Node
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


def edge_key(
    edge: Edge,
) -> Tuple[
    str, str, EdgeType, Optional[str], Optional[str], Optional[str], Optional[Exposure]
]:
    return (
        edge.from_node,
        edge.to_node,
        edge.type,
        edge.from_boundary,
        edge.to_boundary,
        edge.reason,
        edge.exposure,
    )


def compute_diff(base: BoundaryGraph, head: BoundaryGraph) -> Diff:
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
    )
