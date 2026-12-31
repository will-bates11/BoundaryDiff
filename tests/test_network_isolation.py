"""Losing NetworkPolicy isolation is a change in the graph and a risk finding."""

from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import BoundaryGraph, Node, NodeType
from boundarydiff.parsers.k8s import parse_k8s_manifests

EXAMPLE_POLICY = Path(__file__).resolve().parents[1] / "examples" / "policy.yaml"

WORKLOADS = """\
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: prod}
spec:
  template:
    metadata: {labels: {app: web}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: db, namespace: prod}
spec:
  template:
    metadata: {labels: {app: db}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: db, namespace: staging}
spec:
  template:
    metadata: {labels: {app: db}}
"""

DB_ONLY_WEB = """\
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: db-only-web, namespace: prod}
spec:
  podSelector: {matchLabels: {app: db}}
  policyTypes: [Ingress]
  ingress:
    - from:
        - podSelector: {matchLabels: {app: web}}
"""

DB_EGRESS = """\
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: db-egress, namespace: prod}
spec:
  podSelector: {matchLabels: {app: db}}
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock: {cidr: 10.0.0.0/8}
"""

DEFAULT_DENY = """\
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: default-deny, namespace: prod}
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
"""

DB = "workload:prod:db"
OPEN = {"ingress": "unrestricted", "egress": "unrestricted"}


def _graph(directory, *policies):
    directory.mkdir()
    (directory / "app.yaml").write_text(WORKLOADS + "".join(policies), encoding="utf-8")
    return parse_k8s_manifests(str(directory))


def _isolation(graph):
    return {
        node.id: node.metadata.get("network_isolation")
        for node in graph.nodes
        if node.type == NodeType.WORKLOAD
    }


def _node_finding(base, head, node_id=DB):
    risk = assess_diff_risk(compute_diff(base, head), head_graph=head)
    matches = [item for item in risk["findings"] if item["id"] == node_id]
    assert len(matches) <= 1
    return (matches[0] if matches else None), risk["summary"]


def test_workloads_without_a_selecting_policy_are_unrestricted(tmp_path):
    assert _isolation(_graph(tmp_path / "a")) == {
        "workload:prod:web": OPEN,
        DB: OPEN,
        "workload:staging:db": OPEN,
    }


def test_selected_workload_is_isolated_in_the_policy_directions(tmp_path):
    assert _isolation(_graph(tmp_path / "a", DB_ONLY_WEB)) == {
        "workload:prod:web": OPEN,
        DB: {"ingress": "isolated", "egress": "unrestricted"},
        "workload:staging:db": OPEN,
    }


def test_default_deny_isolates_every_workload_in_its_namespace(tmp_path):
    closed = {"ingress": "isolated", "egress": "isolated"}
    graph = _graph(tmp_path / "a", DEFAULT_DENY)
    assert _isolation(graph) == {
        "workload:prod:web": closed,
        DB: closed,
        "workload:staging:db": OPEN,
    }
    delta = compute_diff(_graph(tmp_path / "b"), graph)
    assert sorted(node.id for node in delta.added_nodes) == [DB, "workload:prod:web"]


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("podSelector: {}", {"ingress": "isolated", "egress": "unrestricted"}),
        (
            "podSelector: {}\n  egress: [{}]",
            {"ingress": "isolated", "egress": "isolated"},
        ),
        (
            "podSelector: {}\n  policyTypes: [Egress]",
            {"ingress": "unrestricted", "egress": "isolated"},
        ),
    ],
)
def test_policy_types_default_like_the_kubernetes_api(tmp_path, spec, expected):
    policy = (
        "---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n"
        f"metadata: {{name: p, namespace: prod}}\nspec:\n  {spec}\n"
    )
    assert _isolation(_graph(tmp_path / "a", policy))[DB] == expected


@pytest.mark.filterwarnings("ignore:.*matched no modeled workloads")
def test_unresolved_selection_is_unknown_isolation(tmp_path):
    tmp_path.joinpath("svc.yaml").write_text(
        "apiVersion: v1\nkind: Service\nmetadata: {name: api, namespace: prod}\n"
        "spec: {selector: {app: api}}\n"
        "---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n"
        "metadata: {name: p, namespace: prod}\n"
        "spec:\n  podSelector: {matchLabels: {tier: backend}}\n",
        encoding="utf-8",
    )
    with pytest.warns(UserWarning, match="incomplete pod labels"):
        graph = parse_k8s_manifests(str(tmp_path))
    assert _isolation(graph) == {
        "workload:prod:api": {"ingress": "unknown", "egress": "unrestricted"}
    }
    assert "k8s.network_policy_unresolved" in {gap.code for gap in graph.coverage.gaps}


def test_removing_the_only_ingress_policy_is_a_high_finding(tmp_path):
    base = _graph(tmp_path / "base", DB_ONLY_WEB)
    head = _graph(tmp_path / "head")
    finding, summary = _node_finding(base, head)
    assert finding["score"] == 7
    assert finding["severity"] == "high"
    assert "network_isolation_removed=ingress" in finding["signals"]
    assert finding["reason"] == (
        "NetworkPolicy isolation removed: ingress is now unrestricted"
    )
    assert summary["max_severity"] == "high"


def test_removing_the_only_egress_policy_is_a_medium_finding(tmp_path):
    base = _graph(tmp_path / "base", DB_EGRESS)
    head = _graph(tmp_path / "head")
    finding, _ = _node_finding(base, head)
    assert finding["score"] == 4
    assert finding["signals"] == [
        "node_type=workload",
        "network_isolation_removed=egress",
        "changed=network_isolation",
        "changed=network_peers",
    ]


def test_removing_default_deny_reports_both_directions(tmp_path):
    base = _graph(tmp_path / "base", DEFAULT_DENY)
    head = _graph(tmp_path / "head")
    finding, _ = _node_finding(base, head)
    assert finding["score"] == 10
    assert finding["reason"] == (
        "NetworkPolicy isolation removed: ingress is now unrestricted, "
        "egress is now unrestricted"
    )


def test_isolation_that_another_policy_still_provides_is_not_a_change(tmp_path):
    base = _graph(tmp_path / "base", DB_ONLY_WEB, DEFAULT_DENY)
    head = _graph(tmp_path / "head", DEFAULT_DENY)
    assert _isolation(base) == _isolation(head)
    finding, _ = _node_finding(base, head)
    # The rule that is gone admitted a peer, which is no wider access.
    assert finding["score"] == 1
    assert finding["signals"] == ["node_type=workload", "changed=network_peers"]


def test_gaining_isolation_is_not_an_isolation_finding(tmp_path):
    base = _graph(tmp_path / "base")
    head = _graph(tmp_path / "head", DB_ONLY_WEB)
    finding, _ = _node_finding(base, head)
    assert finding["score"] == 1
    assert finding["reason"] == (
        "node modified: network_isolation, network_peers changed"
    )
    assert finding["signals"] == [
        "node_type=workload",
        "changed=network_isolation",
        "changed=network_peers",
    ]


def test_a_new_unrestricted_workload_is_not_an_isolation_finding(tmp_path):
    base = _graph(tmp_path / "base")
    (tmp_path / "empty").mkdir()
    empty = parse_k8s_manifests(str(tmp_path / "empty"))
    finding, _ = _node_finding(empty, base)
    assert finding["score"] == 1


@pytest.mark.parametrize(
    "after",
    [
        None,
        {},
        {"network_isolation": "isolated"},
        {"network_isolation": {"ingress": 7}},
    ],
)
def test_isolation_that_is_no_longer_established_fails_closed(after):
    """Artifacts are untrusted input, so a malformed head state counts as lost."""
    before = Node(
        DB, NodeType.WORKLOAD, "db", {"network_isolation": {"ingress": "isolated"}}
    )
    head = Node(DB, NodeType.WORKLOAD, "db", after)
    finding, _ = _node_finding(BoundaryGraph([before], []), BoundaryGraph([head], []))
    assert finding["score"] == 7
    assert (
        finding["reason"] == "NetworkPolicy isolation removed: ingress is now unknown"
    )


def test_example_policy_blocks_network_policy_removal(tmp_path):
    runner = CliRunner()
    _graph(tmp_path / "base-src", DB_ONLY_WEB)
    _graph(tmp_path / "head-src")
    for side in ("base", "head"):
        scan = runner.invoke(
            app,
            [
                "scan",
                "--path",
                str(tmp_path / f"{side}-src"),
                "--out",
                str(tmp_path / side),
            ],
        )
        assert scan.exit_code == 0, scan.output
    out = tmp_path / "diff"
    diff = runner.invoke(
        app,
        [
            "diff",
            "--base",
            str(tmp_path / "base"),
            "--head",
            str(tmp_path / "head"),
            "--out",
            str(out),
        ],
    )
    assert diff.exit_code == 0, diff.output
    assert "risk score=7, max severity=high" in diff.output
    review = (out / "diff.md").read_text(encoding="utf-8")
    assert "Network isolation: ingress isolated, egress unrestricted" in review
    assert "Network isolation: ingress unrestricted, egress unrestricted" in review
    explained = runner.invoke(app, ["explain", "--diff", str(out / "diff.json")])
    assert (
        "[HIGH score=7] workload:prod:db (workload): "
        "NetworkPolicy isolation removed: ingress is now unrestricted"
    ) in explained.output
    result = runner.invoke(
        app,
        [
            "policy",
            "--diff",
            str(out / "diff.json"),
            "--policy",
            str(EXAMPLE_POLICY),
            "--base-snapshot",
            str(tmp_path / "base" / "boundaries.json"),
            "--head-snapshot",
            str(tmp_path / "head" / "boundaries.json"),
        ],
    )
    assert result.exit_code == 1, result.output
    assert "rule block_severity_at_or_above" in result.output
