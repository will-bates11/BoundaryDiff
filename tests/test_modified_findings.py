"""A node or relationship that exists on both sides is reported as modified."""

from pathlib import Path

import pytest

from boundarydiff.diff.diff import Diff, compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import (
    BoundaryGraph,
    Edge,
    EdgeType,
    Exposure,
    ExposureState,
    Node,
    NodeType,
)
from boundarydiff.parsers.k8s import parse_k8s_manifests

CORPUS = Path(__file__).parent / "drift_cases"
ROLE = "boundary:rbac_role:default:reader"
POLICY = "boundary:iam_policy:p"


def _findings(diff, head=None):
    return {item["id"]: item for item in assess_diff_risk(diff, head)["findings"]}


def _node_diff(before, after):
    return Diff([after], [before], [], [])


def test_role_that_gains_a_verb_is_a_modified_node():
    base = parse_k8s_manifests(str(CORPUS / "rbac-expanded" / "base"))
    head = parse_k8s_manifests(str(CORPUS / "rbac-expanded" / "head"))

    finding = _findings(compute_diff(base, head), head)[ROLE]

    assert finding["change"] == "modified"
    assert finding["reason"] == "node modified: rules changed, 1 grant added"
    assert finding["signals"] == [
        "node_type=boundary",
        "modified_boundary",
        "changed=rules",
        "grants_added=1",
    ]
    assert (finding["score"], finding["severity"]) == (3, "medium")


def test_new_node_is_still_reported_as_new():
    node = Node(ROLE, NodeType.BOUNDARY, "reader", {"rules": []})

    finding = _findings(Diff([node], [], [], []))[ROLE]

    assert finding["change"] == "added"
    assert finding["reason"] == "new node introduced"
    assert finding["signals"] == ["node_type=boundary", "new_boundary"]


def test_node_that_replaces_another_id_is_new():
    old = Node("boundary:rbac_role:default:old", NodeType.BOUNDARY, "old", {})
    new = Node(ROLE, NodeType.BOUNDARY, "reader", {})

    finding = _findings(Diff([new], [old], [], []))[ROLE]

    assert finding["change"] == "added"
    assert finding["reason"] == "new node introduced"


@pytest.mark.parametrize(
    ("node_type", "signal", "score"),
    [
        (NodeType.ENDPOINT, "modified_endpoint", 3),
        (NodeType.IDENTITY, "modified_identity", 4),
        (NodeType.BOUNDARY, "modified_boundary", 3),
    ],
)
def test_modified_node_keeps_the_score_of_its_head_state(node_type, signal, score):
    before = Node("x:a", node_type, "a", {"note": 1})
    after = Node("x:a", node_type, "a", {"note": 2})

    finding = _findings(_node_diff(before, after))["x:a"]

    assert finding["signals"] == [
        f"node_type={node_type.value}",
        signal,
        "changed=note",
    ]
    assert finding["score"] == score


def test_modified_workload_names_what_changed():
    before = Node("workload:shop:ledger", NodeType.WORKLOAD, "ledger", {})
    after = Node("workload:shop:ledger", NodeType.DATASTORE, "ledger", {})

    finding = _findings(_node_diff(before, after))["workload:shop:ledger"]

    assert finding["change"] == "modified"
    assert finding["reason"] == "node modified: type changed"
    assert finding["signals"] == ["node_type=datastore", "changed=type"]
    assert finding["score"] == 1


def test_every_changed_part_is_listed_in_a_stable_order():
    before = Node("identity:x", NodeType.IDENTITY, "old", {"b": 1, "kept": 0, "a": 1})
    after = Node("identity:x", NodeType.IDENTITY, "new", {"kept": 0, "a": 2, "c": 3})

    finding = _findings(_node_diff(before, after))["identity:x"]

    assert finding["reason"] == "node modified: name, a, b, c changed"
    assert finding["signals"][2:] == [
        "changed=name",
        "changed=a",
        "changed=b",
        "changed=c",
    ]


def test_privilege_that_the_change_adds_is_marked():
    before = Node(POLICY, NodeType.BOUNDARY, "p", {"privileges": ["all_actions"]})
    after = Node(
        POLICY,
        NodeType.BOUNDARY,
        "p",
        {"privileges": ["all_actions", "iam_escalation"]},
    )

    finding = _findings(_node_diff(before, after))[POLICY]

    assert finding["signals"] == [
        "node_type=boundary",
        "modified_boundary",
        "privilege=all_actions",
        "privilege=iam_escalation",
        "privilege_added=iam_escalation",
        "changed=privileges",
    ]
    assert finding["score"] == 6


def test_privilege_that_was_already_held_is_not_marked_as_added():
    before = Node(POLICY, NodeType.BOUNDARY, "p", {"privileges": ["all_actions"]})
    after = Node(
        POLICY, NodeType.BOUNDARY, "p", {"privileges": ["all_actions"], "n": 1}
    )

    finding = _findings(_node_diff(before, after))[POLICY]

    assert not [s for s in finding["signals"] if s.startswith("privilege_added")]
    assert finding["score"] == 6


def test_new_node_does_not_mark_its_privileges_as_added():
    node = Node(POLICY, NodeType.BOUNDARY, "p", {"privileges": ["all_actions"]})

    finding = _findings(Diff([node], [], [], []))[POLICY]

    assert finding["signals"] == [
        "node_type=boundary",
        "new_boundary",
        "privilege=all_actions",
    ]


def test_lost_isolation_is_a_modification_with_its_own_reason():
    node_id = "workload:prod:db"
    before = Node(
        node_id, NodeType.WORKLOAD, "db", {"network_isolation": {"ingress": "isolated"}}
    )
    after = Node(
        node_id,
        NodeType.WORKLOAD,
        "db",
        {"network_isolation": {"ingress": "unrestricted"}},
    )

    finding = _findings(_node_diff(before, after))[node_id]

    assert finding["change"] == "modified"
    assert finding["reason"] == (
        "NetworkPolicy isolation removed: ingress is now unrestricted"
    )
    assert finding["signals"] == [
        "node_type=workload",
        "network_isolation_removed=ingress",
        "changed=network_isolation",
    ]


@pytest.mark.parametrize("metadata", [None, {}])
def test_absent_metadata_in_an_artifact_is_compared_without_failing(metadata):
    before = Node("identity:x", NodeType.IDENTITY, "x", {"a": 1})
    after = Node("identity:x", NodeType.IDENTITY, "x", metadata)

    finding = _findings(_node_diff(before, after))["identity:x"]

    assert finding["change"] == "modified"
    assert all(isinstance(signal, str) for signal in finding["signals"])
    assert finding["reason"].startswith("node modified")


def _rule(reason, exposure=None):
    return Edge(
        "boundary:app",
        "boundary:db",
        EdgeType.CROSSES_BOUNDARY,
        [],
        reason=reason,
        exposure=exposure,
    )


def test_relationship_that_changes_its_rule_is_modified():
    before = _rule("Ingress rule ports 5432-5432 protocol tcp")
    after = _rule("Ingress rule ports 0-65535 protocol tcp")

    report = assess_diff_risk(Diff([], [], [after], [before]))

    assert [(item["change"], item["reason"]) for item in report["findings"]] == [
        ("modified", "Ingress rule ports 0-65535 protocol tcp")
    ]


def test_relationship_that_changes_its_exposure_is_modified():
    before = _rule("rule", Exposure(ExposureState.PRIVATE, "internal"))
    after = _rule("rule", Exposure(ExposureState.PUBLIC, "internet-facing"))

    report = assess_diff_risk(Diff([], [], [after], [before]))

    assert [item["change"] for item in report["findings"]] == ["modified"]


def test_new_relationship_is_added():
    report = assess_diff_risk(Diff([], [], [_rule("rule")], []))

    assert [item["change"] for item in report["findings"]] == ["added"]


def test_relationships_that_cannot_be_paired_are_added():
    before = [_rule("rule a"), _rule("rule b")]
    after = [_rule("rule c")]

    report = assess_diff_risk(Diff([], [], after, before))

    assert [item["change"] for item in report["findings"]] == ["added"]


def test_relationship_of_another_type_between_the_same_nodes_is_added():
    before = Edge("workload:a", "workload:b", EdgeType.CALLS, [], reason="r")
    after = Edge("workload:a", "workload:b", EdgeType.READS, [], reason="r")

    report = assess_diff_risk(Diff([], [], [after], [before]))

    assert [item["change"] for item in report["findings"]] == ["added"]


def test_modified_findings_count_like_added_ones():
    before = Node(ROLE, NodeType.BOUNDARY, "reader", {"rules": [1]})
    after = Node(ROLE, NodeType.BOUNDARY, "reader", {"rules": [2]})

    summary = assess_diff_risk(_node_diff(before, after))["summary"]

    assert summary["added_findings"] == 1
    assert summary["total_score"] == 3
    assert summary["counts"]["medium"] == 1


def test_head_graph_is_optional_for_a_modified_node():
    before = Node(ROLE, NodeType.BOUNDARY, "reader", {"rules": [1]})
    after = Node(ROLE, NodeType.BOUNDARY, "reader", {"rules": [2]})
    head = BoundaryGraph([after], [])

    assert _findings(_node_diff(before, after)) == _findings(
        _node_diff(before, after), head
    )
