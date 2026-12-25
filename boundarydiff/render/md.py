from pathlib import Path

from boundarydiff.model.boundary import BoundaryGraph
from boundarydiff.render.review import markdown_text


def render_md(graph: BoundaryGraph, out_dir: str):
    """Write a Markdown summary. Names come from scanned input and are escaped."""
    lines = ["# Trust Boundaries", "", "## Nodes", ""]
    lines.extend(
        f"- {node.type.value}: {markdown_text(node.name)}" for node in graph.nodes
    )
    lines.extend(["", "## Edges", ""])
    lines.extend(
        f"- {markdown_text(edge.from_node)} -> {markdown_text(edge.to_node)} "
        f"({edge.type.value})"
        for edge in graph.edges
    )
    (Path(out_dir) / "boundaries.md").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )
