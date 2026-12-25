"""Generated reports must be safe to view and stable across platforms."""

from boundarydiff.model.boundary import (
    BoundaryGraph,
    Edge,
    EdgeType,
    Node,
    NodeType,
)
from boundarydiff.render.md import render_md


def test_markdown_summary_is_utf8_and_escapes_scanned_names(tmp_path):
    hostile = "x\n\n# Injected heading\n[click](http://evil.example)"
    graph = BoundaryGraph(
        [
            Node("endpoint:café.example.com", NodeType.ENDPOINT, "café.example.com"),
            Node(f"endpoint:{hostile}", NodeType.ENDPOINT, hostile),
        ],
        [
            Edge(
                f"endpoint:{hostile}",
                "workload:default:app",
                EdgeType.CALLS,
                [],
            )
        ],
    )
    render_md(graph, str(tmp_path))
    text = (tmp_path / "boundaries.md").read_bytes().decode("utf-8")
    assert "- endpoint: café.example.com" in text
    # Only the report's own three headings start a line with a heading marker.
    assert [line for line in text.splitlines() if line.startswith("#")] == [
        "# Trust Boundaries",
        "## Nodes",
        "## Edges",
    ]
    assert "[click]" not in text
    assert "\\[click\\]" in text
