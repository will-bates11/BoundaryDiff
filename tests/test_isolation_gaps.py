"""A workload that a change leaves without NetworkPolicy isolation is reported."""

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import Diff, compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import Node, NodeType
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.policy.policy import check_policy

OPEN = {"ingress": "unrestricted", "egress": "unrestricted"}
CLOSED = {"ingress": "isolated", "egress": "isolated"}
INGRESS_ONLY = {"ingress": "isolated", "egress": "unrestricted"}
EGRESS_ONLY = {"ingress": "unrestricted", "egress": "isolated"}
RULE = "require_network_isolation"


def _deployment(name, namespace="prod"):
    return (
        "apiVersion: apps/v1\nkind: Deployment\n"
        f"metadata: {{name: {name}, namespace: {namespace}}}\n"
        f"spec:\n  template:\n    metadata: {{labels: {{app: {name}}}}}\n"
    )


def _policy_for(name, namespace="prod"):
    return (
        "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n"
        f"metadata: {{name: only-web-{name}, namespace: {namespace}}}\n"
        f"spec:\n  podSelector: {{matchLabels: {{app: {name}}}}}\n"
        "  policyTypes: [Ingress]\n  ingress:\n    - from:\n"
        "        - podSelector: {matchLabels: {app: web}}\n"
    )


def _write(root, *documents):
    root.mkdir(parents=True, exist_ok=True)
    (root / "app.yaml").write_bytes("---\n".join(documents).encode("utf-8"))
    return root


def _graph(root, *documents):
    return parse_k8s_manifests(str(_write(root, *documents)))


def _workload(name, isolation, namespace="prod", **metadata):
    if isolation is not None:
        metadata["network_isolation"] = isolation
    return Node(f"workload:{namespace}:{name}", NodeType.WORKLOAD, name, metadata)


def _finding(diff, node_id):
    return {item["id"]: item for item in assess_diff_risk(diff)["findings"]}[node_id]


def test_renaming_an_isolated_workload_away_from_its_policy_is_reported(tmp_path):
    base = _graph(
        tmp_path / "base", _deployment("web"), _deployment("db"), _policy_for("db")
    )
    head = _graph(tmp_path / "head", _deployment("web"), _deployment("db2"))

    risk = assess_diff_risk(compute_diff(base, head), head)
    finding = {item["id"]: item for item in risk["findings"]}["workload:prod:db2"]

    assert finding["change"] == "added"
    assert finding["reason"] == (
        "NetworkPolicy isolation not replaced: ingress is unrestricted, "
        "removed workload:prod:db was isolated"
    )
    assert finding["signals"] == [
        "node_type=workload",
        "network_isolation_not_replaced=ingress",
    ]
    assert (finding["score"], finding["severity"]) == (7, "high")


def test_replacement_that_keeps_its_isolation_is_an_ordinary_new_node(tmp_path):
    base = _graph(
        tmp_path / "base", _deployment("web"), _deployment("db"), _policy_for("db")
    )
    head = _graph(
        tmp_path / "head", _deployment("web"), _deployment("db2"), _policy_for("db2")
    )

    risk = assess_diff_risk(compute_diff(base, head), head)
    finding = {item["id"]: item for item in risk["findings"]}["workload:prod:db2"]

    assert finding["reason"] == "new node introduced"
    assert finding["signals"] == ["node_type=workload"]
    assert finding["score"] == 1


def test_new_workload_in_a_repository_without_network_policy_is_not_flagged(tmp_path):
    base = _graph(tmp_path / "base", _deployment("web"), _deployment("db"))
    head = _graph(tmp_path / "head", _deployment("web"), _deployment("db2"))

    risk = assess_diff_risk(compute_diff(base, head), head)
    finding = {item["id"]: item for item in risk["findings"]}["workload:prod:db2"]

    assert finding["reason"] == "new node introduced"
    assert finding["signals"] == ["node_type=workload"]
    assert finding["score"] == 1


@pytest.mark.parametrize(
    ("removed", "added", "directions", "score"),
    [
        (CLOSED, OPEN, ["ingress", "egress"], 10),
        (INGRESS_ONLY, OPEN, ["ingress"], 7),
        (EGRESS_ONLY, OPEN, ["egress"], 4),
        (CLOSED, INGRESS_ONLY, ["egress"], 4),
        (CLOSED, CLOSED, [], 1),
        (OPEN, OPEN, [], 1),
        (INGRESS_ONLY, EGRESS_ONLY, ["ingress"], 7),
    ],
)
def test_each_direction_is_compared_on_its_own(removed, added, directions, score):
    diff = Diff([_workload("db2", added)], [_workload("db", removed)], [], [])

    finding = _finding(diff, "workload:prod:db2")

    assert finding["signals"][1:] == [
        f"network_isolation_not_replaced={direction}" for direction in directions
    ]
    assert finding["score"] == score


def test_unknown_isolation_does_not_replace_isolation():
    head = {"ingress": "unknown", "egress": "isolated"}
    diff = Diff([_workload("db2", head)], [_workload("db", CLOSED)], [], [])

    finding = _finding(diff, "workload:prod:db2")

    assert finding["reason"] == (
        "NetworkPolicy isolation not replaced: ingress is unknown, "
        "removed workload:prod:db was isolated"
    )
    assert finding["score"] == 7


@pytest.mark.parametrize("record", ["isolated", ["ingress"], {"ingress": 7}, {}])
def test_malformed_isolation_record_of_a_new_workload_fails_closed(record):
    """Artifacts are untrusted input, so a state that cannot be read is unknown."""
    diff = Diff([_workload("db2", record)], [_workload("db", INGRESS_ONLY)], [], [])

    finding = _finding(diff, "workload:prod:db2")

    assert finding["signals"][1:] == ["network_isolation_not_replaced=ingress"]
    assert finding["score"] == 7


def test_removed_workload_of_another_namespace_is_not_a_replacement():
    diff = Diff(
        [_workload("db2", OPEN, "staging")], [_workload("db", CLOSED, "prod")], [], []
    )

    finding = _finding(diff, "workload:staging:db2")

    assert finding["reason"] == "new node introduced"
    assert finding["score"] == 1


def test_modified_workload_is_not_a_removed_workload():
    """The node that stays is compared with itself, not with the new one."""
    diff = Diff(
        [_workload("db", CLOSED, note=2), _workload("api", OPEN)],
        [_workload("db", CLOSED, note=1)],
        [],
        [],
    )

    assert _finding(diff, "workload:prod:api")["reason"] == "new node introduced"
    assert _finding(diff, "workload:prod:db")["reason"] == (
        "node modified: note changed"
    )


def test_node_without_an_isolation_record_is_not_compared():
    function = Node("workload:lambda:fn", NodeType.WORKLOAD, "fn", {})
    diff = Diff([function], [_workload("old", CLOSED, "lambda")], [], [])

    finding = _finding(diff, "workload:lambda:fn")

    assert finding["reason"] == "new node introduced"
    assert finding["score"] == 1


def test_every_removed_isolated_workload_is_named():
    diff = Diff(
        [_workload("all", OPEN)],
        [_workload("b", INGRESS_ONLY), _workload("a", CLOSED), _workload("c", OPEN)],
        [],
        [],
    )

    assert _finding(diff, "workload:prod:all")["reason"] == (
        "NetworkPolicy isolation not replaced: ingress is unrestricted, "
        "egress is unrestricted, removed workload:prod:a, workload:prod:b "
        "was isolated"
    )


def _policy(tmp_path, settings=""):
    path = tmp_path / "policy.yaml"
    path.write_bytes(f"rules:\n  - type: {RULE}\n{settings}".encode("utf-8"))
    return str(path)


def _violations(tmp_path, diff, settings=""):
    return [
        (item["rule"], item["severity"], item["message"])
        for item in check_policy(diff, _policy(tmp_path, settings))
    ]


def test_rule_blocks_a_new_workload_without_isolation(tmp_path):
    diff = Diff([_workload("db2", OPEN)], [], [], [])

    assert _violations(tmp_path, diff) == [
        (
            RULE,
            "high",
            "Workload without NetworkPolicy isolation: workload:prod:db2 "
            "(ingress unrestricted, egress unrestricted)",
        )
    ]


def test_rule_passes_an_isolated_workload(tmp_path):
    assert _violations(tmp_path, Diff([_workload("db2", CLOSED)], [], [], [])) == []


@pytest.mark.parametrize(
    ("settings", "state", "expected"),
    [
        ("", INGRESS_ONLY, [("medium", "(egress unrestricted)")]),
        ("    directions: [ingress]\n", INGRESS_ONLY, []),
        (
            "    directions: [egress]\n",
            INGRESS_ONLY,
            [("medium", "(egress unrestricted)")],
        ),
        (
            "    directions: [ingress]\n",
            EGRESS_ONLY,
            [("high", "(ingress unrestricted)")],
        ),
        ("    directions: ingress\n", OPEN, [("high", "(ingress unrestricted)")]),
        (
            "    directions: [egress, ingress]\n",
            {"ingress": "unknown", "egress": "unrestricted"},
            [("high", "(ingress unknown, egress unrestricted)")],
        ),
    ],
)
def test_rule_checks_the_listed_directions(tmp_path, settings, state, expected):
    diff = Diff([_workload("db2", state)], [], [], [])

    assert [
        (severity, message[message.index("(") :])
        for _, severity, message in _violations(tmp_path, diff, settings)
    ] == expected


@pytest.mark.parametrize(
    ("settings", "blocked"),
    [
        ("    namespaces: [prod]\n", ["workload:prod:db2"]),
        ("    namespaces: prod\n", ["workload:prod:db2"]),
        (
            "    namespaces: [staging, prod]\n",
            ["workload:prod:db2", "workload:staging:db2"],
        ),
        ("    namespaces: [other]\n", []),
        ("", ["workload:prod:db2", "workload:staging:db2"]),
    ],
)
def test_rule_can_be_limited_to_namespaces(tmp_path, settings, blocked):
    diff = Diff(
        [_workload("db2", OPEN, "prod"), _workload("db2", OPEN, "staging")], [], [], []
    )

    assert [
        message.split(": ", 1)[1].split(" ", 1)[0]
        for _, _, message in _violations(tmp_path, diff, settings)
    ] == blocked


def test_rule_blocks_isolation_that_a_change_removes(tmp_path):
    diff = Diff([_workload("db", OPEN)], [_workload("db", INGRESS_ONLY)], [], [])

    assert _violations(tmp_path, diff) == [
        (
            RULE,
            "high",
            "Workload without NetworkPolicy isolation: workload:prod:db "
            "(ingress unrestricted)",
        )
    ]


@pytest.mark.parametrize(
    ("before", "after"),
    [(OPEN, OPEN), (OPEN, INGRESS_ONLY), (INGRESS_ONLY, CLOSED), (OPEN, CLOSED)],
)
def test_rule_does_not_blame_a_change_for_what_was_open_before(tmp_path, before, after):
    diff = Diff(
        [_workload("db", after, note=2)], [_workload("db", before, note=1)], [], []
    )

    assert _violations(tmp_path, diff) == []


def test_rule_skips_nodes_without_an_isolation_record(tmp_path):
    diff = Diff(
        [
            Node("workload:lambda:fn", NodeType.WORKLOAD, "fn", {}),
            Node("endpoint:public", NodeType.ENDPOINT, "public", None),
            Node("boundary:rbac_role:prod:r", NodeType.BOUNDARY, "r", {"rules": []}),
        ],
        [],
        [],
        [],
    )

    assert _violations(tmp_path, diff) == []


@pytest.mark.parametrize("record", ["isolated", ["ingress"], {"ingress": 7}, {}, None])
def test_rule_fails_closed_on_a_malformed_isolation_record(tmp_path, record):
    node = Node(
        "workload:prod:db2", NodeType.WORKLOAD, "db2", {"network_isolation": record}
    )

    assert _violations(tmp_path, Diff([node], [], [], [])) == [
        (
            RULE,
            "high",
            "Workload without NetworkPolicy isolation: workload:prod:db2 "
            "(ingress unknown, egress unknown)",
        )
    ]


def test_rule_reports_the_source_of_the_workload(tmp_path):
    head = _graph(tmp_path / "head", _deployment("db2"))
    diff = compute_diff(_graph(tmp_path / "base"), head)

    (violation,) = check_policy(diff, _policy(tmp_path))

    assert violation["score"] == 7
    assert violation["context"]["node"] == "workload:prod:db2"
    assert violation["context"]["network_isolation"] == OPEN
    assert violation["context"]["evidence"] == [
        {"file": "app.yaml", "line_range": None, "resource_name": "db2"}
    ]


@pytest.mark.parametrize(
    "settings",
    [
        "    direction: [ingress]\n",
        "    severity: high\n",
        "    directions: []\n",
        "    directions: [sideways]\n",
        "    directions: [ingress, 7]\n",
        "    directions: {ingress: true}\n",
        "    namespaces: []\n",
        "    namespaces: ['']\n",
        "    namespaces: [prod, 7]\n",
        "    namespaces: {prod: true}\n",
    ],
)
def test_rule_rejects_unknown_and_malformed_settings(tmp_path, settings):
    with pytest.raises(ValueError, match="Rule 1"):
        check_policy(Diff([], [], [], []), _policy(tmp_path, settings))


def test_policy_command_blocks_the_replacement_and_names_isolation(tmp_path):
    _write(tmp_path / "base", _deployment("web"), _deployment("db"), _policy_for("db"))
    _write(tmp_path / "head", _deployment("web"), _deployment("db2"))
    runner = CliRunner()
    for side in ("base", "head"):
        result = runner.invoke(
            app,
            [
                "scan",
                "--path",
                str(tmp_path / side),
                "--out",
                str(tmp_path / f"{side}-out"),
            ],
        )
        assert result.exit_code == 0, result.output
    result = runner.invoke(
        app,
        [
            "diff",
            "--base",
            str(tmp_path / "base-out"),
            "--head",
            str(tmp_path / "head-out"),
            "--out",
            str(tmp_path / "diff"),
        ],
    )
    assert result.exit_code == 0, result.output

    result = runner.invoke(
        app,
        [
            "policy",
            "--diff",
            str(tmp_path / "diff" / "diff.json"),
            "--policy",
            _policy(tmp_path, "    namespaces: [prod]\n"),
        ],
    )

    assert result.exit_code == 1
    assert (
        "Workload without NetworkPolicy isolation: workload:prod:db2 "
        "(ingress unrestricted, egress unrestricted)"
    ) in result.output

    explained = runner.invoke(
        app, ["explain", "--diff", str(tmp_path / "diff" / "diff.json")]
    )
    assert "NetworkPolicy isolation not replaced: ingress is unrestricted" in (
        explained.output
    )
