from boundarydiff.model.boundary import BoundaryGraph


def render_md(graph: BoundaryGraph, out_dir: str):
    with open(f"{out_dir}/boundaries.md", "w") as f:
        f.write("# Trust Boundaries\n\n")
        f.write("## Nodes\n\n")
        for node in graph.nodes:
            f.write(f"- {node.type.value}: {node.name}\n")
        f.write("\n## Edges\n\n")
        for edge in graph.edges:
            f.write(f"- {edge.from_node} -> {edge.to_node} ({edge.type.value})\n")
