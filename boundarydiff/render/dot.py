import json
from pathlib import Path

import pydot

from boundarydiff.model.boundary import BoundaryGraph


def render_dot(graph: BoundaryGraph, out_dir: str):
    dot = pydot.Dot(graph_type="digraph", strict=False)
    for node in graph.nodes:
        dot.add_node(
            pydot.Node(
                json.dumps(node.id, ensure_ascii=False),
                label=json.dumps(node.name, ensure_ascii=False),
                type=node.type.value,
            )
        )
    for edge in graph.edges:
        dot.add_edge(
            pydot.Edge(
                json.dumps(edge.from_node, ensure_ascii=False),
                json.dumps(edge.to_node, ensure_ascii=False),
                label=edge.type.value,
            )
        )
    (Path(out_dir) / "boundaries.dot").write_text(dot.to_string(), encoding="utf-8")
