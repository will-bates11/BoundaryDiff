import json
import re
from pathlib import Path
from typing import Any, Dict, List

from boundarydiff.diff.diff import Diff, edge_key
from boundarydiff.model.boundary import (
    Admits,
    BoundaryGraph,
    Edge,
    EdgeType,
    Evidence,
    Exposure,
    ExposureState,
    Moved,
    NetworkRule,
    Node,
    NodeType,
    Traffic,
)
from boundarydiff.model.coverage import CoverageGap, ScanCoverage
from boundarydiff.model.generator import read_generator

MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
ARTIFACT_LIMIT = "64 MiB"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
RULE_DIRECTIONS = frozenset(rule.value for rule in NetworkRule)
ADMITTED = frozenset(item.value for item in Admits)


def load_object(path: Path) -> Dict[str, Any]:
    with path.open("rb") as file:
        payload = file.read(MAX_ARTIFACT_BYTES + 1)
    if len(payload) > MAX_ARTIFACT_BYTES:
        raise ValueError(f"{path.name} exceeds the {ARTIFACT_LIMIT} artifact limit")
    try:
        data = json.loads(
            payload.decode("utf-8"),
            parse_constant=_invalid_constant,
            object_pairs_hook=_unique_object,
        )
    except (UnicodeError, ValueError) as exc:
        raise ValueError(f"{path.name} is not valid UTF-8 JSON") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path.name} must contain a JSON object")
    return data


def _unique_object(pairs):
    record = {}
    for key, value in pairs:
        if key in record:
            raise ValueError("Duplicate JSON object field")
        record[key] = value
    return record


def _invalid_constant(value: str) -> None:
    raise ValueError("Expected a finite JSON number")


def _records(data: Dict[str, Any], field: str) -> List[Dict[str, Any]]:
    records = data.get(field)
    if not isinstance(records, list) or not all(
        isinstance(record, dict) for record in records
    ):
        raise ValueError(f"{field} must be an array of objects")
    return records


def _string(record: Dict[str, Any], field: str) -> str:
    value = record.get(field)
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} must be a nonempty string")
    return value


def _optional_string(record: Dict[str, Any], field: str):
    value = record.get(field)
    if value is not None and not isinstance(value, str):
        raise ValueError(f"{field} must be a string or null")
    return value


def _evidence(record: Dict[str, Any]) -> list[Evidence]:
    return [
        Evidence(
            file=_optional_string(item, "file") or "",
            line_range=_optional_string(item, "line_range"),
            resource_name=_optional_string(item, "resource_name") or "",
        )
        for item in _records(record, "evidence")
    ]


def _nodes(data: Dict[str, Any], field: str) -> List[Node]:
    nodes = []
    seen = set()
    for record in _records(data, field):
        node_id = _string(record, "id")
        if node_id in seen:
            raise ValueError(f"{field} contains duplicate node IDs")
        seen.add(node_id)
        metadata = record.get("metadata")
        if metadata is not None and not isinstance(metadata, dict):
            raise ValueError("metadata must be an object or null")
        nodes.append(
            Node(
                node_id,
                NodeType(_string(record, "type")),
                _string(record, "name"),
                metadata,
                _evidence(record) if "evidence" in record else [],
            )
        )
    return nodes


def _traffic(value: Any) -> Traffic:
    if not isinstance(value, dict) or set(value) != {"ports", "ranges"}:
        raise ValueError("traffic must include ports and ranges")
    for texts in value.values():
        if not isinstance(texts, list) or not all(
            isinstance(text, str) for text in texts
        ):
            raise ValueError("ports and ranges of traffic must be lists of strings")
    if not value["ports"]:
        raise ValueError("traffic must include a port")
    return Traffic(tuple(value["ports"]), tuple(value["ranges"]))


def _edges(data: Dict[str, Any], field: str) -> List[Edge]:
    edges = []
    seen = set()
    for record in _records(data, field):
        exposure = None
        if "exposure" in record:
            entry = record["exposure"]
            if not isinstance(entry, dict) or set(entry) != {"state", "basis"}:
                raise ValueError("exposure must include state and basis")
            exposure = Exposure(
                ExposureState(_string(entry, "state")), _string(entry, "basis")
            )
        network_rule = None
        if "network_rule" in record:
            value = record["network_rule"]
            # The type is checked first: a list or an object cannot be
            # looked up in a set.
            if not isinstance(value, str) or value not in RULE_DIRECTIONS:
                raise ValueError("network_rule must be ingress or egress")
            network_rule = NetworkRule(value)
        admits = None
        if "admits" in record:
            value = record["admits"]
            if not isinstance(value, str) or value not in ADMITTED:
                raise ValueError("admits must be anyone, addresses, or principals")
            admits = Admits(value)
        restrictions = record.get("restrictions", [])
        if not isinstance(restrictions, list) or not all(
            isinstance(text, str) for text in restrictions
        ):
            raise ValueError("restrictions must be a list of strings")
        traffic = _traffic(record["traffic"]) if "traffic" in record else None
        edge = Edge(
            _string(record, "from_node"),
            _string(record, "to_node"),
            EdgeType(_string(record, "type")),
            _evidence(record),
            _optional_string(record, "from_boundary"),
            _optional_string(record, "to_boundary"),
            _optional_string(record, "reason"),
            exposure,
            network_rule,
            admits,
            tuple(restrictions),
            traffic,
        )
        key = edge_key(edge)
        if key in seen:
            raise ValueError(f"{field} contains duplicate relationships")
        seen.add(key)
        edges.append(edge)
    return edges


def _moved(data: Dict[str, Any]) -> List[Moved]:
    """An artifact without a renamed resource has no such list."""
    fields = ("from_node", "to_node", "from_address", "to_address")
    return [
        Moved(*(_string(record, field) for field in fields))
        for record in (_records(data, "moved") if "moved" in data else ())
    ]


def _content(gap: dict[str, Any]) -> str:
    if "content" not in gap:
        return ""
    content = gap["content"]
    if not isinstance(content, str) or not DIGEST.fullmatch(content):
        raise ValueError("coverage gap content must be a SHA-256 digest")
    return content


def read_coverage(value: Any) -> ScanCoverage | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError("coverage must be an object")
    inputs = value.get("inputs")
    if not isinstance(inputs, list) or not all(
        isinstance(name, str) and name for name in inputs
    ):
        raise ValueError("coverage inputs must be an array of source paths")
    gaps = [
        CoverageGap(
            _string(item, "code"),
            _string(item, "file"),
            _string(item, "resource"),
            _string(item, "message"),
            _content(item),
        )
        for item in _records(value, "gaps")
    ]
    origins = value.get("origins", [])
    if not isinstance(origins, list) or not all(
        isinstance(origin, str) and origin for origin in origins
    ):
        raise ValueError("coverage origins must be an array of strings")
    unmodeled = value.get("unmodeled_resources", 0)
    if type(unmodeled) is not int or unmodeled < 0:
        raise ValueError("coverage unmodeled_resources must be a whole number")
    excluded = value.get("excluded", [])
    if not isinstance(excluded, list) or not all(
        isinstance(name, str) and name for name in excluded
    ):
        raise ValueError("coverage excluded must be an array of paths")
    if "excluded_inputs" not in value:
        # A scan before 0.41.0 recorded no list. Without an excluded path
        # there is nothing that a list could hold.
        excluded_inputs = None if excluded else []
    else:
        excluded_inputs = value["excluded_inputs"]
        if not isinstance(excluded_inputs, list) or not all(
            isinstance(name, str) and name for name in excluded_inputs
        ):
            raise ValueError("coverage excluded_inputs must be an array of paths")
        # A file is listed because a path of excluded covers it, so one that
        # none covers is not something that a scan wrote.
        if not all(
            not name.endswith("/")
            and any(
                name == path or (path.endswith("/") and name.startswith(path))
                for path in excluded
            )
            for name in excluded_inputs
        ):
            raise ValueError(
                "coverage excluded_inputs must be under the excluded paths"
            )
    report = ScanCoverage.collect(
        inputs, gaps, origins, unmodeled, excluded, excluded_inputs
    )
    if value.get("status") != report.status:
        raise ValueError("coverage status disagrees with its diagnostics")
    return report


def read_graph(path: Path) -> BoundaryGraph:
    data = load_object(path)
    version = data.get("version", "1.0")
    if version != "1.0":
        raise ValueError("Unsupported boundary graph version")
    return BoundaryGraph(
        _nodes(data, "nodes"),
        _edges(data, "edges"),
        version,
        read_coverage(data.get("coverage")),
        # An artifact of an earlier release has no record.
        read_generator(data["generator"]) if "generator" in data else None,
        moved=_moved(data),
    )


def read_diff(data: Dict[str, Any]) -> Diff:
    coverage = data.get("coverage", {})
    if not isinstance(coverage, dict):
        raise ValueError("diff coverage must be an object")
    if "coverage" in data and set(coverage) != {"base", "head"}:
        raise ValueError("diff coverage requires base and head")
    if "generator" in data:
        read_generator(data["generator"])
    generators = data.get("snapshot_generators", {"base": None, "head": None})
    if not isinstance(generators, dict) or set(generators) != {"base", "head"}:
        raise ValueError("diff snapshot_generators requires base and head")
    base_generator, head_generator = (
        None if generators[side] is None else read_generator(generators[side])
        for side in ("base", "head")
    )
    return Diff(
        _nodes(data, "added_nodes"),
        _nodes(data, "removed_nodes"),
        _edges(data, "added_edges"),
        _edges(data, "removed_edges"),
        read_coverage(coverage.get("base")),
        read_coverage(coverage.get("head")),
        base_generator,
        head_generator,
        _moved(data),
    )
