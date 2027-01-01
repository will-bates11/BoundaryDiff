"""A policy that names something that no snapshot holds says so.

A mistyped namespace or node ID would otherwise switch a rule or an exception
off without a sign. It is no error, because what a policy names can be absent
for good reasons.
"""

import warnings

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.model.boundary import BoundaryGraph, Edge, EdgeType, Node, NodeType
from boundarydiff.model.coverage import CoverageGap, ScanCoverage
from boundarydiff.policy.policy import check_policy
from boundarydiff.render.json import render_json

ISOLATED = {"network_isolation": {"ingress": "isolated", "egress": "isolated"}}
ISOLATION = "rules:\n  - type: require_network_isolation\n    namespaces: %s\n"
EXCEPTION = "rules:\n  - type: no_new_public_ingress\nexceptions:\n  - %s\n"


def workload(namespace, name="web"):
    return Node(
        f"workload:{namespace}:{name}", NodeType.WORKLOAD, name, metadata=ISOLATED
    )


def binding(scope):
    return Edge(
        "identity:sa:dev:ci",
        "boundary:rbac_cluster_role:admin",
        EdgeType.CROSSES_BOUNDARY,
        [],
        to_boundary=scope,
    )


def coverage(files=(), gaps=()):
    return ScanCoverage(gaps=tuple(gaps), excluded_inputs=tuple(files))


SHOP = BoundaryGraph([workload("shop")], [], coverage=coverage())


def decide(tmp_path, policy, base=SHOP, head=SHOP, known=True):
    path = tmp_path / "policy.yaml"
    path.write_text(policy, encoding="utf-8")
    notices, exceptions = [], []
    with warnings.catch_warnings(record=True) as warned:
        warnings.simplefilter("always")
        violations = check_policy(
            compute_diff(base, head),
            str(path),
            notices=notices,
            exceptions=exceptions,
            snapshots=(base, head) if known else None,
        )
    assert violations == []
    texts = [item["message"] for item in notices]
    assert [str(item.message) for item in warned] == texts
    return texts, [(item["status"], item["subject"]) for item in exceptions]


def missing(namespace):
    return (
        f"Neither snapshot has a Kubernetes workload in the namespace {namespace}, "
        "so require_network_isolation checks nothing there"
    )


@pytest.mark.parametrize(
    "namespaces,texts",
    [
        ("[shpo]", [missing("shpo")]),
        ("shpo", [missing("shpo")]),
        ("[shop, a, b, a]", [missing("a"), missing("b")]),
        ("[shop]", []),
    ],
)
def test_namespace_that_no_snapshot_holds_is_named(tmp_path, namespaces, texts):
    assert decide(tmp_path, ISOLATION % namespaces) == (texts, [])


def test_namespace_of_one_side_is_enough(tmp_path):
    empty = BoundaryGraph([], [], coverage=coverage())

    assert decide(tmp_path, ISOLATION % "[shop]", SHOP, empty) == ([], [])
    assert decide(tmp_path, ISOLATION % "[shop]", empty, SHOP) == ([], [])


def test_rule_without_namespaces_names_none(tmp_path):
    policy = "rules:\n  - type: require_network_isolation\n"

    assert decide(tmp_path, policy) == ([], [])


def test_nothing_is_said_without_the_snapshots(tmp_path):
    assert decide(tmp_path, ISOLATION % "[shpo]", known=False) == ([], [])
    policy = EXCEPTION % "{node: 'workload:shpo:web', reason: r}"
    assert decide(tmp_path, policy, known=False) == ([], [])


GAP = CoverageGap("k8s.x", "a.yaml", "Service/a", "m")
FULL = BoundaryGraph(
    [
        workload("shop"),
        Node("identity:sa:dev:ci", NodeType.IDENTITY, "ci"),
        Node("boundary:rbac_cluster_role:admin", NodeType.BOUNDARY, "admin"),
    ],
    [binding("namespace:dev")],
    coverage=coverage(["chart/a.yaml"], [GAP]),
)
GRANT = (
    "{from_node: 'identity:sa:dev:ci', "
    "to_node: 'boundary:rbac_cluster_role:admin', type: %s, reason: r%s}"
)


@pytest.mark.parametrize(
    "entry,subject",
    [
        ("{node: 'workload:shop:web', reason: r}", None),
        ("{node: 'workload:shpo:web', reason: r}", "workload:shpo:web"),
        # What an expired exception names is no less missing.
        (
            "{node: 'workload:shpo:web', reason: r, expires: 2020-01-01}",
            "workload:shpo:web",
        ),
        (GRANT % ("crosses_boundary", ""), None),
        (GRANT % ("crosses_boundary", ", scope: 'namespace:dev'"), None),
        (
            GRANT % ("crosses_boundary", ", scope: 'namespace:dve'"),
            "identity:sa:dev:ci -> boundary:rbac_cluster_role:admin "
            "(crosses_boundary, namespace:dve)",
        ),
        (
            GRANT % ("calls", ""),
            "identity:sa:dev:ci -> boundary:rbac_cluster_role:admin (calls)",
        ),
        ("{excluded_input: chart/a.yaml, reason: r}", None),
        ("{excluded_input: chart/b.yaml, reason: r}", "chart/b.yaml"),
        ("{gap: k8s.x, file: a.yaml, resource: Service/a, reason: r}", None),
        (
            "{gap: k8s.x, file: a.yaml, resource: Service/b, reason: r}",
            "k8s.x in a.yaml (Service/b)",
        ),
    ],
)
def test_exception_for_what_no_snapshot_holds_is_named(tmp_path, entry, subject):
    expected = [] if subject is None else [("not_found", subject)]

    assert decide(tmp_path, EXCEPTION % entry, FULL, FULL) == ([], expected)
    # One side is enough, whichever it is. A gap or a file that the head
    # gains, and a grant, are what the change does.
    assert decide(tmp_path, EXCEPTION % entry, FULL, SHOP) == ([], expected)


def test_exception_that_applies_is_not_missing(tmp_path):
    entry = GRANT % ("crosses_boundary", ", scope: 'namespace:dev'")

    _, exceptions = decide(tmp_path, EXCEPTION % entry, SHOP, FULL)

    assert [status for status, _ in exceptions] == ["applied"]


@pytest.mark.parametrize("report", [None, ScanCoverage(excluded_inputs=None)])
def test_side_that_does_not_record_files_could_hold_one(tmp_path, report):
    """Nothing is claimed to be missing that a snapshot does not record."""
    old = BoundaryGraph([workload("shop")], [], coverage=report)
    policy = EXCEPTION % "{excluded_input: chart/b.yaml, reason: r}"

    assert decide(tmp_path, policy, old, SHOP) == ([], [])


def test_side_without_coverage_could_have_a_gap(tmp_path):
    old = BoundaryGraph([workload("shop")], [])
    policy = EXCEPTION % "{gap: c, file: f, resource: r, reason: r}"

    assert decide(tmp_path, policy, old, SHOP) == ([], [])


def test_command_and_report_say_it_and_pass(tmp_path):
    for side in ("base", "head"):
        (tmp_path / side).mkdir()
        render_json(SHOP, tmp_path / side)
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        ISOLATION % "[shpo]"
        + "exceptions:\n  - {node: 'workload:shpo:web', reason: 'Seen in <b>'}\n",
        encoding="utf-8",
    )
    base, head = (str(tmp_path / s / "boundaries.json") for s in ("base", "head"))
    runner = CliRunner()
    result = runner.invoke(
        app,
        ["diff", "--base", str(tmp_path / "base"), "--head", str(tmp_path / "head")]
        + ["--out", str(tmp_path / "d")],
    )
    assert result.exit_code == 0, result.output

    with pytest.warns(UserWarning, match="namespace shpo"):
        result = runner.invoke(
            app,
            ["policy", "--diff", str(tmp_path / "d" / "diff.json")]
            + ["--policy", str(policy), "--report", str(tmp_path / "r.md")]
            + ["--base-snapshot", base, "--head-snapshot", head],
        )

    assert result.exit_code == 0, result.output
    line = "Exception names nothing in either snapshot: workload:shpo:web: Seen in <b>"
    assert line in result.output
    report = (tmp_path / "r.md").read_text(encoding="utf-8")
    assert "Passed." in report
    assert "- Warning, rule `require_network_isolation`: " in report
    assert "- Names nothing in either snapshot: workload:shpo:web" in report
    assert "<b>" not in report
