import textwrap

from boundarydiff.diff.diff import Diff
from boundarydiff.model.boundary import Edge, EdgeType
from boundarydiff.policy.policy import check_policy


def _empty_diff_with_edge(edge: Edge) -> Diff:
    return Diff(added_nodes=[], removed_nodes=[], added_edges=[edge], removed_edges=[])


def test_no_new_public_ingress_catches_crosses_boundary(tmp_path):
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        textwrap.dedent("""
            rules:
              - type: no_new_public_ingress
            """).strip(),
        encoding="utf-8",
    )

    diff = _empty_diff_with_edge(
        Edge(
            from_node="endpoint:public",
            to_node="boundary:db_sg",
            type=EdgeType.CROSSES_BOUNDARY,
            evidence=[],
            reason="public ingress",
        )
    )

    violations = check_policy(diff, str(policy_file))
    assert len(violations) == 1
    assert violations[0]["rule"] == "no_new_public_ingress"
    assert "New public ingress" in violations[0]["message"]
    assert violations[0]["severity"] in {"high", "critical"}


def test_no_new_public_ingress_respects_configured_edge_types(tmp_path):
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        textwrap.dedent("""
            rules:
              - type: no_new_public_ingress
                edge_types: ["crosses_boundary"]
            """).strip(),
        encoding="utf-8",
    )

    diff = _empty_diff_with_edge(
        Edge(
            from_node="endpoint:public",
            to_node="workload:default:api",
            type=EdgeType.CALLS,
            evidence=[],
            reason="public call",
        )
    )

    violations = check_policy(diff, str(policy_file))
    assert violations == []


def test_max_total_risk_score_rule(tmp_path):
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        textwrap.dedent("""
            rules:
              - type: max_total_risk_score
                threshold: 1
            """).strip(),
        encoding="utf-8",
    )

    diff = _empty_diff_with_edge(
        Edge(
            from_node="endpoint:public",
            to_node="boundary:db",
            type=EdgeType.CROSSES_BOUNDARY,
            evidence=[],
            reason="public ingress",
        )
    )

    violations = check_policy(diff, str(policy_file))
    assert len(violations) == 1
    assert violations[0]["rule"] == "max_total_risk_score"
    assert "exceeds threshold" in violations[0]["message"]


def test_block_severity_at_or_above_rule(tmp_path):
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        textwrap.dedent("""
            rules:
              - type: block_severity_at_or_above
                severity: high
            """).strip(),
        encoding="utf-8",
    )

    diff = _empty_diff_with_edge(
        Edge(
            from_node="endpoint:public",
            to_node="workload:default:backend",
            type=EdgeType.CALLS,
            evidence=[],
            reason="ingress route",
        )
    )

    violations = check_policy(diff, str(policy_file))
    assert len(violations) == 1
    assert violations[0]["rule"] == "block_severity_at_or_above"
