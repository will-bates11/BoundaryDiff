import json
from dataclasses import asdict
from pathlib import Path

from boundarydiff.model.boundary import BoundaryGraph
from boundarydiff.model.coverage import ScanCoverage
from boundarydiff.model.generator import generator_to_dict
from boundarydiff.render.files import output_file


def node_to_dict(node):
    record = {
        "id": node.id,
        "type": node.type.value,
        "name": node.name,
        "metadata": node.metadata,
    }
    if node.evidence:
        record["evidence"] = [asdict(item) for item in node.evidence]
    return record


def edge_to_dict(edge):
    record = {
        "from_node": edge.from_node,
        "to_node": edge.to_node,
        "type": edge.type.value,
        "evidence": [
            {
                "file": e.file,
                "line_range": e.line_range,
                "resource_name": e.resource_name,
            }
            for e in edge.evidence
        ],
        "from_boundary": edge.from_boundary,
        "to_boundary": edge.to_boundary,
        "reason": edge.reason,
    }
    if edge.exposure is not None:
        record["exposure"] = asdict(edge.exposure)
    if edge.network_rule is not None:
        record["network_rule"] = edge.network_rule.value
    if edge.admits is not None:
        record["admits"] = edge.admits.value
    return record


def coverage_to_dict(coverage: ScanCoverage | None):
    if coverage is None:
        return None
    record = {
        "status": coverage.status,
        "inputs": list(coverage.inputs),
        "gaps": [asdict(gap) for gap in coverage.gaps],
    }
    if coverage.origins:
        record["origins"] = list(coverage.origins)
    if coverage.unmodeled_resources:
        record["unmodeled_resources"] = coverage.unmodeled_resources
    if coverage.excluded:
        record["excluded"] = list(coverage.excluded)
        # Written with the paths, also when empty, so that a reader can tell
        # a scan that found no such file from one that recorded no list.
        if coverage.excluded_inputs is not None:
            record["excluded_inputs"] = list(coverage.excluded_inputs)
    return record


def render_json(graph: BoundaryGraph, out_dir: str):
    data = {
        "nodes": [node_to_dict(n) for n in graph.nodes],
        "edges": [edge_to_dict(e) for e in graph.edges],
        "version": graph.version,
    }
    if graph.coverage is not None:
        data["coverage"] = coverage_to_dict(graph.coverage)
    if graph.generator is not None:
        data["generator"] = generator_to_dict(graph.generator)
    with output_file(Path(out_dir) / "boundaries.json") as f:
        json.dump(data, f, indent=2, sort_keys=True)
