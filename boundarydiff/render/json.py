import json
import os
from dataclasses import asdict
from pathlib import Path

from boundarydiff.model.artifacts import ARTIFACT_LIMIT, MAX_ARTIFACT_BYTES
from boundarydiff.model.boundary import BoundaryGraph
from boundarydiff.model.coverage import ScanCoverage
from boundarydiff.model.generator import generator_to_dict
from boundarydiff.render.files import output_file


def write_artifact(path: Path, data: dict) -> None:
    """Write an artifact that a later command reads.

    One above the size that is read back is an error, and writing ends there.
    The command that reads it would refuse it, after this one had succeeded.
    """
    size = 0
    encoder = json.JSONEncoder(indent=2, sort_keys=True)
    with output_file(path) as file:
        for part in encoder.iterencode(data):
            # The encoder writes ASCII alone, and a line break as this system
            # has it.
            size += len(part) + part.count("\n") * (len(os.linesep) - 1)
            if size > MAX_ARTIFACT_BYTES:
                raise ValueError(
                    f"{path.name} would exceed the "
                    f"{ARTIFACT_LIMIT} artifact limit, so it is not written"
                )
            file.write(part)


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
    if edge.restrictions:
        record["restrictions"] = list(edge.restrictions)
    if edge.traffic is not None:
        record["traffic"] = {
            "ports": list(edge.traffic.ports),
            "ranges": list(edge.traffic.ranges),
        }
    return record


def coverage_to_dict(coverage: ScanCoverage | None):
    if coverage is None:
        return None
    record = {
        "status": coverage.status,
        "inputs": list(coverage.inputs),
        "gaps": [
            {
                name: value
                for name, value in asdict(gap).items()
                if value or name != "content"
            }
            for gap in coverage.gaps
        ],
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
    if graph.moved:
        data["moved"] = [asdict(item) for item in graph.moved]
    write_artifact(Path(out_dir) / "boundaries.json", data)
