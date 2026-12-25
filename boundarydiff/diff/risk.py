from dataclasses import asdict
from typing import Any, Dict, List, Tuple

from boundarydiff.diff.diff import Diff
from boundarydiff.model.boundary import (
    BoundaryGraph,
    Edge,
    EdgeType,
    ExposureState,
    Node,
    NodeType,
)

SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

EDGE_BASE_SCORE = {
    EdgeType.CALLS: 2,
    EdgeType.READS: 3,
    EdgeType.WRITES: 3,
    EdgeType.ASSUMES_IDENTITY: 4,
    EdgeType.CROSSES_BOUNDARY: 4,
}

PUBLIC_MARKERS = ("public", "internet", "0.0.0.0/0", "::/0")
SENSITIVE_MARKERS = (
    "db",
    "database",
    "redis",
    "rds",
    "postgres",
    "mysql",
    "mongo",
    "sql",
    "s3",
    "bucket",
    "secret",
    "kms",
)


def severity_from_score(score: int) -> str:
    if score >= 9:
        return "critical"
    if score >= 6:
        return "high"
    if score >= 3:
        return "medium"
    return "low"


def _is_public_identifier(identifier: str) -> bool:
    candidate = (identifier or "").lower()
    return any(marker in candidate for marker in PUBLIC_MARKERS)


def _is_sensitive_identifier(identifier: str) -> bool:
    candidate = (identifier or "").lower()
    return any(marker in candidate for marker in SENSITIVE_MARKERS)


def _is_sensitive_destination(node_id: str, node_lookup: Dict[str, Node]) -> bool:
    node = node_lookup.get(node_id)
    if node and node.type == NodeType.DATASTORE:
        return True
    return _is_sensitive_identifier(node_id)


def score_edge(edge: Edge, node_lookup: Dict[str, Node]) -> Tuple[int, List[str]]:
    score = EDGE_BASE_SCORE.get(edge.type, 1)
    signals: List[str] = [f"edge_type={edge.type.value}"]

    if edge.exposure is not None:
        signals.append(f"exposure={edge.exposure.state.value}")
        public_source = edge.exposure.state == ExposureState.PUBLIC
    else:
        public_source = _is_public_identifier(edge.from_node)
    if public_source:
        score += 4
        signals.append("public_source")

    if edge.type == EdgeType.ASSUMES_IDENTITY:
        score += 2
        signals.append("identity_assumption")

    if _is_sensitive_destination(edge.to_node, node_lookup):
        score += 3
        signals.append("sensitive_destination")

    reason = (edge.reason or "").lower()
    if "egress" in reason or "ingress" in reason:
        score += 1
        signals.append("network_exposure_rule")

    return min(score, 10), signals


def score_node(
    node: Node, exposure_states: set[ExposureState] | None = None
) -> Tuple[int, List[str]]:
    score = 1
    signals: List[str] = [f"node_type={node.type.value}"]

    if node.type == NodeType.ENDPOINT:
        score = 3
        signals.append("new_endpoint")
        public_endpoint = (
            ExposureState.PUBLIC in exposure_states
            if exposure_states
            else _is_public_identifier(node.id) or _is_public_identifier(node.name)
        )
        if public_endpoint:
            score += 3
            signals.append("public_endpoint")
    elif node.type == NodeType.IDENTITY:
        score = 4
        signals.append("new_identity")
    elif node.type == NodeType.BOUNDARY:
        score = 3
        signals.append("new_boundary")

    return min(score, 10), signals


def _empty_summary() -> Dict[str, Any]:
    return {
        "total_score": 0,
        "max_severity": "low",
        "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "added_findings": 0,
    }


def assess_diff_risk(diff: Diff, head_graph: BoundaryGraph = None) -> Dict[str, Any]:
    node_lookup: Dict[str, Node] = {}
    if head_graph:
        node_lookup.update({node.id: node for node in head_graph.nodes})
    node_lookup.update({node.id: node for node in diff.added_nodes})

    exposure_by_node: dict[str, set[ExposureState]] = {}
    for edge in head_graph.edges if head_graph else diff.added_edges:
        if edge.exposure is not None:
            exposure_by_node.setdefault(edge.from_node, set()).add(edge.exposure.state)

    findings: List[Dict[str, Any]] = []

    for edge in diff.added_edges:
        score, signals = score_edge(edge, node_lookup)
        findings.append(
            {
                "kind": "edge",
                "change": "added",
                "id": f"{edge.from_node}->{edge.to_node}:{edge.type.value}",
                "from_node": edge.from_node,
                "to_node": edge.to_node,
                "edge_type": edge.type.value,
                "score": score,
                "severity": severity_from_score(score),
                "signals": signals,
                "reason": edge.reason,
            }
        )
        if edge.exposure is not None:
            findings[-1]["exposure"] = asdict(edge.exposure)

    for node in diff.added_nodes:
        score, signals = score_node(node, exposure_by_node.get(node.id))
        findings.append(
            {
                "kind": "node",
                "change": "added",
                "id": node.id,
                "node_type": node.type.value,
                "score": score,
                "severity": severity_from_score(score),
                "signals": signals,
                "reason": "new node introduced",
            }
        )

    findings.sort(key=lambda item: item["score"], reverse=True)

    summary = _empty_summary()
    if findings:
        summary["total_score"] = sum(item["score"] for item in findings)
        summary["added_findings"] = len(findings)

        max_rank = 1
        for item in findings:
            sev = item["severity"]
            summary["counts"][sev] = summary["counts"].get(sev, 0) + 1
            if SEVERITY_RANK[sev] > max_rank:
                max_rank = SEVERITY_RANK[sev]

        for severity, rank in SEVERITY_RANK.items():
            if rank == max_rank:
                summary["max_severity"] = severity
                break

    return {"summary": summary, "findings": findings}


def compare_severity(left: str, right: str) -> int:
    return SEVERITY_RANK.get(left.lower(), 0) - SEVERITY_RANK.get(right.lower(), 0)
