from html import escape
from pathlib import Path

from boundarydiff.model.boundary import BoundaryGraph
from boundarydiff.render.files import output_file


def render_html(graph: BoundaryGraph, output_dir: str):
    """Render a local graph and its evidence without executable content."""
    node_labels = {node.id: node.name for node in graph.nodes}
    for edge in graph.edges:
        node_labels.setdefault(edge.from_node, edge.from_node)
        node_labels.setdefault(edge.to_node, edge.to_node)

    columns = 3
    positions = {
        node_id: (45 + index % columns * 280, 42 + index // columns * 92)
        for index, node_id in enumerate(node_labels)
    }
    height = max(100, ((len(positions) + columns - 1) // columns) * 92 + 18)
    lines = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">",
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>BoundaryDiff Graph</title>",
        "<style>body{font:1rem system-ui;margin:1.5rem;color:#172237}"
        "section{overflow:auto}svg{min-width:48rem;background:#f4f7fa}"
        "li{margin:.5rem 0;overflow-wrap:anywhere}summary{cursor:pointer}</style>",
        '</head><body><h1>Trust boundaries</h1><section aria-label="Graph">',
        f'<svg width="885" height="{height}" role="img" aria-label="Graph of trust relationships">',
        '<defs><marker id="arrow" markerWidth="7" markerHeight="7" refX="6" refY="3" '
        'orient="auto"><path d="M0 0 L7 3 L0 6 Z" fill="#465974"/></marker></defs>',
    ]
    for edge in graph.edges:
        x1, y1 = positions[edge.from_node]
        x2, y2 = positions[edge.to_node]
        lines.append(
            f'<path d="M{x1 + 220} {y1} C{x1 + 245} {y1 - 33},'
            f'{x2 - 25} {y2 - 33},{x2} {y2}" stroke="#465974" '
            'fill="none" marker-end="url(#arrow)">'
            f"<title>{escape(edge.type.value)}</title></path>"
        )
    for node_id, (x, y) in positions.items():
        label = node_labels[node_id]
        lines.append(
            f'<g><title>{escape(node_id)}</title><rect x="{x}" y="{y - 15}" '
            'width="220" height="30" rx="5" fill="#dbe9f5"/>'
            f'<text x="{x + 8}" y="{y + 5}" font-size="12">'
            f"{escape(label[:29])}</text></g>"
        )
    lines.append("</svg></section><h2>Relationships</h2><ul>")
    for edge in graph.edges:
        lines.append(
            f"<li><details><summary>{escape(edge.from_node)} → "
            f"{escape(edge.to_node)} ({escape(edge.type.value)})</summary>"
            f"<p>{escape(edge.reason or '')}</p><ul>"
        )
        for item in edge.evidence:
            lines.append(f"<li>{escape(item.file)} {escape(item.resource_name)}</li>")
        lines.extend(
            f"<li>Restriction: {escape(text)}</li>" for text in edge.restrictions
        )
        lines.append("</ul></details></li>")
    lines.append("</ul></body></html>")
    with output_file(Path(output_dir) / "boundaries.html") as file:
        file.write("\n".join(lines))
