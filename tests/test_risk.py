from boundarydiff.diff.diff import Diff
from boundarydiff.diff.risk import assess_diff_risk, severity_from_score
from boundarydiff.model.boundary import Edge, EdgeType


def test_severity_from_score():
    assert severity_from_score(1) == "low"
    assert severity_from_score(3) == "medium"
    assert severity_from_score(7) == "high"
    assert severity_from_score(9) == "critical"


def test_assess_diff_risk_with_public_edge():
    diff = Diff(
        added_nodes=[],
        removed_nodes=[],
        added_edges=[
            Edge(
                from_node="endpoint:public",
                to_node="boundary:db",
                type=EdgeType.CROSSES_BOUNDARY,
                evidence=[],
                reason="Ingress rule open to public internet port 80",
            )
        ],
        removed_edges=[],
    )

    report = assess_diff_risk(diff)
    assert report["summary"]["total_score"] > 0
    assert report["summary"]["max_severity"] in {"high", "critical"}
    assert len(report["findings"]) == 1
    assert report["findings"][0]["kind"] == "edge"
