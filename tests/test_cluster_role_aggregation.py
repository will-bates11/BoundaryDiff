"""A ClusterRole node records what decides aggregation."""

import json

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.parsers.k8s import parse_k8s_manifests

ADMIN = "rbac.authorization.k8s.io/aggregate-to-admin"
CUSTOM = "rbac.example.test/aggregate"
RULES = [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}]


def _cluster_role(name="reader", labels=None, aggregation=None, kind="ClusterRole"):
    document = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": kind,
        "metadata": {"name": name},
        "rules": RULES,
    }
    if labels is not None:
        document["metadata"]["labels"] = labels
    if aggregation is not None:
        document["aggregationRule"] = aggregation
    return json.dumps(document)


def _scan(tmp_path, *documents, **files):
    tmp_path.mkdir(parents=True, exist_ok=True)
    if documents:
        files["roles.yaml"] = "\n---\n".join(documents)
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    return parse_k8s_manifests(str(tmp_path))


def _metadata(graph, name="reader", kind="cluster_role"):
    prefix = f"boundary:rbac_{kind}:"
    return {node.id: node for node in graph.nodes}[prefix + name].metadata


def _selectors(*selectors):
    return {"clusterRoleSelectors": list(selectors)}


def test_cluster_role_without_labels_records_no_aggregation_labels(tmp_path):
    graph = _scan(tmp_path, _cluster_role())

    assert _metadata(graph) == {"rules": RULES, "aggregation_labels": {}}


def test_built_in_aggregation_label_is_recorded_and_other_labels_are_not(tmp_path):
    labels = {
        ADMIN: "true",
        "rbac.authorization.k8s.io/aggregate-to-view": "true",
        "helm.sh/chart": "app-1.2.3",
        "app.kubernetes.io/version": "1.2.3",
    }

    graph = _scan(tmp_path, _cluster_role(labels=labels))

    assert _metadata(graph)["aggregation_labels"] == {
        ADMIN: "true",
        "rbac.authorization.k8s.io/aggregate-to-view": "true",
    }


def test_label_that_no_selector_names_does_not_change_the_node(tmp_path):
    before = _scan(tmp_path / "a", _cluster_role(labels={"helm.sh/chart": "app-1"}))
    after = _scan(tmp_path / "b", _cluster_role(labels={"helm.sh/chart": "app-2"}))

    diff = compute_diff(before, after)

    assert (diff.added_nodes, diff.removed_nodes) == ([], [])


@pytest.mark.parametrize(
    "before,after",
    [
        (None, {ADMIN: "true"}),
        ({ADMIN: "true"}, None),
        ({ADMIN: "true"}, {ADMIN: "false"}),
    ],
)
def test_aggregation_label_change_changes_the_node(tmp_path, before, after):
    base = _scan(tmp_path / "a", _cluster_role(labels=before))
    head = _scan(tmp_path / "b", _cluster_role(labels=after))

    diff = compute_diff(base, head)

    assert [node.id for node in diff.added_nodes] == [
        "boundary:rbac_cluster_role:reader"
    ]


def test_aggregation_rule_is_recorded_as_written(tmp_path):
    rule = _selectors({"matchLabels": {CUSTOM: "true"}})

    graph = _scan(tmp_path, _cluster_role("all", aggregation=rule))

    assert _metadata(graph, "all") == {
        "rules": RULES,
        "aggregation_labels": {},
        "aggregation_rule": rule,
    }


def test_cluster_role_without_an_aggregation_rule_records_none(tmp_path):
    document = _cluster_role().replace('"rules"', '"aggregationRule": null, "rules"')

    graph = _scan(tmp_path, document)

    assert "aggregation_rule" not in _metadata(graph)


def test_selector_change_changes_the_aggregating_node(tmp_path):
    base = _scan(
        tmp_path / "a",
        _cluster_role("all", aggregation=_selectors({"matchLabels": {CUSTOM: "a"}})),
    )
    head = _scan(
        tmp_path / "b",
        _cluster_role("all", aggregation=_selectors({"matchLabels": {CUSTOM: "b"}})),
    )

    diff = compute_diff(base, head)

    assert [node.id for node in diff.added_nodes] == ["boundary:rbac_cluster_role:all"]


@pytest.mark.parametrize(
    "selector",
    [
        {"matchLabels": {CUSTOM: "true"}},
        {"matchExpressions": [{"key": CUSTOM, "operator": "Exists"}]},
        {"matchExpressions": [{"key": CUSTOM, "operator": "DoesNotExist"}]},
        {"matchExpressions": [{"key": CUSTOM, "operator": "NotIn", "values": ["x"]}]},
    ],
    ids=["matchLabels", "Exists", "DoesNotExist", "NotIn"],
)
def test_label_that_a_selector_in_the_scan_names_is_recorded(tmp_path, selector):
    graph = _scan(
        tmp_path,
        _cluster_role("all", aggregation=_selectors({"matchLabels": {"a": "b"}})),
        _cluster_role(labels={CUSTOM: "true", "team": "core"}),
        **{"other.yaml": _cluster_role("last", aggregation=_selectors(selector))},
    )

    assert _metadata(graph)["aggregation_labels"] == {CUSTOM: "true"}
    assert _metadata(graph, "all")["aggregation_labels"] == {}


def test_selector_of_a_merged_declaration_still_names_its_label(tmp_path):
    graph = _scan(
        tmp_path,
        _cluster_role("all"),
        _cluster_role("all", aggregation=_selectors({"matchLabels": {CUSTOM: "x"}})),
        _cluster_role(labels={CUSTOM: "true"}),
    )

    assert "aggregation_rule" not in _metadata(graph, "all")
    assert _metadata(graph)["aggregation_labels"] == {CUSTOM: "true"}


def test_selector_that_matches_everything_names_no_label(tmp_path):
    graph = _scan(
        tmp_path,
        _cluster_role("all", aggregation=_selectors({})),
        _cluster_role(labels={"team": "core"}),
    )

    assert _metadata(graph)["aggregation_labels"] == {}
    assert _metadata(graph, "all")["aggregation_rule"] == _selectors({})


def test_namespaced_role_records_no_aggregation(tmp_path):
    document = json.loads(
        _cluster_role(labels={ADMIN: "true"}, aggregation=_selectors({}), kind="Role")
    )
    document["metadata"]["namespace"] = "default"

    graph = _scan(tmp_path, json.dumps(document))

    assert _metadata(graph, "default:reader", "role") == {"rules": RULES}


def test_cluster_role_that_is_only_bound_records_nothing(tmp_path):
    binding = json.dumps(
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "grant"},
            "subjects": [{"kind": "ServiceAccount", "name": "app", "namespace": "x"}],
            "roleRef": {"kind": "ClusterRole", "name": "reader"},
        }
    )

    graph = _scan(tmp_path, binding)

    assert _metadata(graph) == {}


MALFORMED_LABELS = {
    "a list": ["a", "b"],
    "a string": "team=core",
    "a number": 5,
}


@pytest.mark.parametrize(
    "labels", MALFORMED_LABELS.values(), ids=MALFORMED_LABELS.keys()
)
def test_labels_that_are_not_a_mapping_are_recorded_as_written(tmp_path, labels):
    # The node then says that its labels were not understood.
    graph = _scan(tmp_path, _cluster_role(labels=labels))

    assert _metadata(graph)["aggregation_labels"] == labels


MALFORMED_RULES = {
    "a string": "all",
    "a list": [{"matchLabels": {CUSTOM: "true"}}],
    "selectors are a string": {"clusterRoleSelectors": "all"},
    "selector is a number": _selectors(1, {"matchLabels": {CUSTOM: "true"}}),
    "matchLabels is a list": _selectors(
        {"matchLabels": ["a"]}, {"matchLabels": {CUSTOM: "true"}}
    ),
    "expressions are a string": _selectors(
        {"matchExpressions": "x"}, {"matchLabels": {CUSTOM: "true"}}
    ),
    "expression is a number": _selectors(
        {"matchExpressions": [1, {"key": CUSTOM, "operator": "Exists"}]}
    ),
    "expression key is a list": _selectors(
        {"matchExpressions": [{"key": ["a"]}, {"key": CUSTOM}]}
    ),
}


@pytest.mark.parametrize("rule", MALFORMED_RULES.values(), ids=MALFORMED_RULES.keys())
def test_malformed_aggregation_rule_is_recorded_and_does_not_stop_the_scan(
    tmp_path, rule
):
    graph = _scan(
        tmp_path,
        _cluster_role("all", aggregation=rule),
        _cluster_role(labels={CUSTOM: "true"}),
    )

    assert _metadata(graph, "all")["aggregation_rule"] == rule
    assert set(_metadata(graph)["aggregation_labels"]) <= {CUSTOM}


def test_values_that_json_cannot_hold_are_recorded_as_text(tmp_path):
    manifest = (
        "apiVersion: rbac.authorization.k8s.io/v1\n"
        "kind: ClusterRole\n"
        "metadata:\n"
        "  name: reader\n"
        f"  labels: {{{ADMIN}: 2001-01-01, 7: seven}}\n"
        "aggregationRule:\n"
        "  clusterRoleSelectors:\n"
        "    - matchLabels: {7: 2001-01-01, since: .nan}\n"
        "rules: []\n"
    )

    graph = _scan(tmp_path, **{"role.yaml": manifest})
    metadata = _metadata(graph)

    assert metadata["aggregation_labels"] == {ADMIN: "2001-01-01", "7": "seven"}
    assert json.loads(json.dumps(metadata["aggregation_rule"], allow_nan=False))


def test_recursive_aggregation_rule_does_not_stop_the_scan(tmp_path):
    manifest = (
        "apiVersion: rbac.authorization.k8s.io/v1\n"
        "kind: ClusterRole\n"
        "metadata: {name: reader}\n"
        "aggregationRule: &rule\n"
        "  clusterRoleSelectors: [*rule]\n"
        "rules: []\n"
    )

    graph = _scan(tmp_path, **{"role.yaml": manifest})

    assert isinstance(_metadata(graph)["aggregation_rule"], str)


def test_scan_writes_the_aggregation_records(tmp_path):
    rule = _selectors({"matchLabels": {CUSTOM: "true"}})
    (tmp_path / "in").mkdir()
    (tmp_path / "in" / "roles.yaml").write_text(
        "\n---\n".join(
            [
                _cluster_role("all", aggregation=rule),
                _cluster_role(labels={CUSTOM: "true", "helm.sh/chart": "app-1"}),
            ]
        ),
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        app, ["scan", "--path", str(tmp_path / "in"), "--out", str(tmp_path / "out")]
    )

    assert result.exit_code == 0, result.output
    written = (tmp_path / "out" / "boundaries.json").read_text("utf-8")
    artifact = json.loads(written)
    nodes = {node["id"]: node["metadata"] for node in artifact["nodes"]}
    assert nodes["boundary:rbac_cluster_role:all"]["aggregation_rule"] == rule
    assert nodes["boundary:rbac_cluster_role:reader"]["aggregation_labels"] == {
        CUSTOM: "true"
    }
    assert "helm.sh/chart" not in written


def _review(tmp_path, base, head):
    runner = CliRunner()
    for side, documents in (("base", base), ("head", head)):
        (tmp_path / side).mkdir()
        (tmp_path / side / "roles.yaml").write_text(
            "\n---\n".join(documents), encoding="utf-8"
        )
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
    return (tmp_path / "diff" / "diff.md").read_text(encoding="utf-8")


def test_review_shows_the_aggregation_label_that_changed(tmp_path):
    report = _review(
        tmp_path,
        [_cluster_role(labels={"helm.sh/chart": "app-1"})],
        [_cluster_role(labels={ADMIN: "true", "helm.sh/chart": "app-1"})],
    )

    assert report.count("Aggregation labels:") == 1
    assert (
        "- Aggregation labels: rbac.authorization.k8s.io/aggregate-to-admin=true"
    ) in report
    assert "node modified: aggregation\\_labels changed" in report
    assert "helm.sh/chart" not in report


def test_review_shows_the_aggregation_rule_on_each_side(tmp_path):
    def rule(value):
        return _selectors({"matchLabels": {CUSTOM: value}})

    report = _review(
        tmp_path,
        [_cluster_role("all", aggregation=rule("a"))],
        [_cluster_role("all", aggregation=rule("b*"))],
    )

    assert report.count("Aggregation rule:") == 2
    assert '"rbac.example.test/aggregate": "a"' in report
    assert '"rbac.example.test/aggregate": "b\\*"' in report


def test_review_shows_labels_that_were_not_understood(tmp_path):
    report = _review(
        tmp_path, [_cluster_role()], [_cluster_role(labels=["<b>x</b>", "y"])]
    )

    assert '- Aggregation labels: \\["&lt;b&gt;x&lt;/b&gt;", "y"\\]' in report
