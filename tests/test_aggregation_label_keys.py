"""A scan can be told which other label keys decide ClusterRole aggregation."""

import json
import shutil
import subprocess

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.parsers.rbac_aggregation import named_label_keys

OPERATOR = "example.test/extends-operator"
ADMIN = "rbac.authorization.k8s.io/aggregate-to-admin"
# Reading secrets is a privilege, so the head score of these roles is 6.
RULES = [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}]
NARROWED = [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}]
READER = "boundary:rbac_cluster_role:reader"


def _role(name="reader", labels=None, rules=RULES, kind="ClusterRole"):
    metadata = {"name": name}
    if labels is not None:
        metadata["labels"] = labels
    return json.dumps(
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": kind,
            "metadata": metadata,
            "rules": rules,
        }
    )


def _write(directory, *documents):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "roles.yaml").write_text("\n---\n".join(documents), encoding="utf-8")
    return directory


def _metadata(tmp_path, *documents, keys=()):
    graph = parse_k8s_manifests(
        str(_write(tmp_path / "in", *documents)), aggregation_label_keys=keys
    )
    return {node.id: node.metadata for node in graph.nodes}


def test_label_under_a_named_key_is_recorded(tmp_path):
    nodes = _metadata(
        tmp_path,
        _role(labels={OPERATOR: "true", "helm.sh/chart": "app-1.0.0"}),
        keys=(OPERATOR,),
    )

    assert nodes[READER] == {
        "rules": RULES,
        "aggregation_labels": {OPERATOR: "true"},
        "aggregation_label_keys": [OPERATOR],
    }


def test_label_under_that_key_is_not_recorded_when_no_key_is_named(tmp_path):
    nodes = _metadata(tmp_path, _role(labels={OPERATOR: "true"}))

    assert nodes[READER] == {"rules": RULES, "aggregation_labels": {}}


def test_named_keys_are_recorded_on_a_role_without_the_label(tmp_path):
    nodes = _metadata(tmp_path, _role(), _role("other"), keys=(OPERATOR,))

    assert nodes[READER]["aggregation_labels"] == {}
    assert nodes[READER]["aggregation_label_keys"] == [OPERATOR]
    assert nodes["boundary:rbac_cluster_role:other"]["aggregation_label_keys"] == [
        OPERATOR
    ]


def test_named_keys_are_recorded_sorted_and_once(tmp_path):
    nodes = _metadata(tmp_path, _role(), keys=("b.test/z", "a.test/y", "b.test/z"))

    assert nodes[READER]["aggregation_label_keys"] == ["a.test/y", "b.test/z"]


def test_key_that_ends_in_a_star_names_a_prefix(tmp_path):
    labels = {
        "example.test/extends-operator": "true",
        "example.test/extends-viewer": "true",
        "example.test/owner": "team",
        "other.test/extends-operator": "true",
    }

    nodes = _metadata(tmp_path, _role(labels=labels), keys=("example.test/extends-*",))

    assert nodes[READER]["aggregation_labels"] == {
        "example.test/extends-operator": "true",
        "example.test/extends-viewer": "true",
    }
    assert nodes[READER]["aggregation_label_keys"] == ["example.test/extends-*"]


def test_key_without_a_star_matches_only_the_whole_key(tmp_path):
    labels = {OPERATOR + "-v2": "true", "x" + OPERATOR: "true"}

    nodes = _metadata(tmp_path, _role(labels=labels), keys=(OPERATOR,))

    assert nodes[READER]["aggregation_labels"] == {}


def test_named_key_adds_to_the_built_in_and_selected_keys(tmp_path):
    aggregator = json.dumps(
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": "all"},
            "aggregationRule": {
                "clusterRoleSelectors": [{"matchLabels": {"picked.test/by": "all"}}]
            },
        }
    )
    labels = {ADMIN: "true", "picked.test/by": "all", OPERATOR: "true", "x": "y"}

    nodes = _metadata(tmp_path, _role(labels=labels), aggregator, keys=(OPERATOR,))

    assert nodes[READER]["aggregation_labels"] == {
        ADMIN: "true",
        "picked.test/by": "all",
        OPERATOR: "true",
    }


def test_named_key_records_nothing_on_other_nodes(tmp_path):
    binding = json.dumps(
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "grant"},
            "subjects": [{"kind": "User", "name": "ann"}],
            "roleRef": {"kind": "ClusterRole", "name": "elsewhere"},
        }
    )

    nodes = _metadata(
        tmp_path,
        _role("local", labels={OPERATOR: "true"}, kind="Role"),
        binding,
        keys=(OPERATOR,),
    )

    assert nodes["boundary:rbac_role:default:local"] == {"rules": RULES}
    assert nodes["boundary:rbac_cluster_role:elsewhere"] == {}


@pytest.mark.parametrize(
    "keys,expected",
    [
        ([], ()),
        ([OPERATOR], (OPERATOR,)),
        (["b/x", "a/x", "b/x"], ("a/x", "b/x")),
        (["example.test/*"], ("example.test/*",)),
        (["plain-name"], ("plain-name",)),
        (["a" * 253 + "/" + "b" * 63], ("a" * 253 + "/" + "b" * 63,)),
    ],
)
def test_named_label_keys_are_accepted(keys, expected):
    assert named_label_keys(keys) == expected


@pytest.mark.parametrize(
    "key",
    [
        "",
        "*",
        " ",
        "example.test/extends operator",
        "example.test/\textends",
        "example.test/extends\n",
        "example.*/extends",
        "example.test/**",
        "*example.test/extends",
        "a" * 318,
        "example.test/\u0000",
        "example.test/\u200bextends",
    ],
)
def test_named_label_key_that_cannot_be_a_label_key_is_rejected(key):
    with pytest.raises(ValueError, match="aggregation label key"):
        named_label_keys([key])


def _scan_cli(tmp_path, name, *documents, keys=()):
    source = _write(tmp_path / f"{name}-in", *documents)
    out = tmp_path / name
    arguments = ["scan", "--path", str(source), "--out", str(out)]
    for key in keys:
        arguments += ["--aggregation-label-key", key]
    result = CliRunner().invoke(app, arguments)
    assert result.exit_code == 0, result.output
    return out


def _explain(tmp_path, base, head):
    runner = CliRunner()
    out = tmp_path / "diff"
    compared = runner.invoke(
        app, ["diff", "--base", str(base), "--head", str(head), "--out", str(out)]
    )
    assert compared.exit_code == 0, compared.output
    explained = runner.invoke(app, ["explain", "--diff", str(out / "diff.json")])
    assert explained.exit_code == 0, explained.output
    return explained.output


def test_narrowed_role_that_gains_a_named_label_keeps_its_score(tmp_path):
    keys = (OPERATOR,)
    base = _scan_cli(tmp_path, "b", _role(), keys=keys)
    head = _scan_cli(
        tmp_path, "h", _role(labels={OPERATOR: "true"}, rules=NARROWED), keys=keys
    )

    output = _explain(tmp_path, base, head)

    assert (
        f"[HIGH score=6] {READER} (boundary): "
        "node modified: aggregation_labels, rules changed, 1 grant removed"
    ) in output


def test_named_label_alone_is_a_modified_node(tmp_path):
    keys = (OPERATOR,)
    base = _scan_cli(tmp_path, "b", _role(), keys=keys)
    head = _scan_cli(tmp_path, "h", _role(labels={OPERATOR: "true"}), keys=keys)

    output = _explain(tmp_path, base, head)

    assert (
        f"[HIGH score=6] {READER} (boundary): "
        "node modified: aggregation_labels changed"
    ) in output


def test_same_change_without_the_option_is_scored_as_before(tmp_path):
    base = _scan_cli(tmp_path, "b", _role())
    head = _scan_cli(tmp_path, "h", _role(labels={OPERATOR: "true"}, rules=NARROWED))

    output = _explain(tmp_path, base, head)

    assert (
        f"[LOW score=1] {READER} (boundary): "
        "node modified: rules changed, 1 grant removed"
    ) in output
    artifact = json.loads((head / "boundaries.json").read_text(encoding="utf-8"))
    assert "aggregation_label_keys" not in json.dumps(artifact)


def test_narrowed_role_with_the_same_named_keys_scores_low(tmp_path):
    keys = (OPERATOR,)
    labels = {OPERATOR: "true"}
    base = _scan_cli(tmp_path, "b", _role(labels=labels), keys=keys)
    head = _scan_cli(tmp_path, "h", _role(labels=labels, rules=NARROWED), keys=keys)

    output = _explain(tmp_path, base, head)

    assert (
        f"[LOW score=1] {READER} (boundary): "
        "node modified: rules changed, 1 grant removed"
    ) in output


@pytest.mark.parametrize(
    "base_keys,head_keys",
    [((), (OPERATOR,)), ((OPERATOR,), ()), ((OPERATOR,), ("other.test/key",))],
    ids=["head only", "base only", "different"],
)
def test_scans_with_different_named_keys_are_not_compared_by_direction(
    tmp_path, base_keys, head_keys
):
    # A label the head scan was not told about would be missing from its
    # record, so the narrowing cannot be trusted and every role says why.
    base = _scan_cli(tmp_path, "b", _role(), _role("other"), keys=base_keys)
    head = _scan_cli(
        tmp_path, "h", _role(rules=NARROWED), _role("other"), keys=head_keys
    )

    output = _explain(tmp_path, base, head)

    assert (
        f"[HIGH score=6] {READER} (boundary): "
        "node modified: aggregation_label_keys, rules changed, 1 grant removed"
    ) in output
    assert (
        "[HIGH score=6] boundary:rbac_cluster_role:other (boundary): "
        "node modified: aggregation_label_keys changed"
    ) in output


def test_named_key_applies_to_rendered_manifests(tmp_path):
    source = _write(tmp_path / "in", _role(labels={OPERATOR: "true"}))
    out = tmp_path / "out"

    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--rendered-kubernetes",
            str(source),
            "--rendered-by",
            "helm",
            "--aggregation-label-key",
            OPERATOR,
            "--out",
            str(out),
        ],
    )

    assert result.exit_code == 0, result.output
    artifact = json.loads((out / "boundaries.json").read_text(encoding="utf-8"))
    nodes = {node["id"]: node for node in artifact["nodes"]}
    assert nodes[READER]["metadata"]["aggregation_labels"] == {OPERATOR: "true"}


@pytest.mark.parametrize("key", ["", "example.*/x", "has space"])
def test_scan_rejects_a_named_key_that_cannot_be_a_label_key(tmp_path, key):
    source = _write(tmp_path / "in", _role())
    out = tmp_path / "out"

    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--path",
            str(source),
            "--out",
            str(out),
            "--aggregation-label-key",
            key,
        ],
    )

    assert result.exit_code == 1
    assert "Error scanning source:" in result.output
    assert "aggregation label key" in result.output
    assert not out.exists()


def _git(repo, *arguments):
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.test",
            "-c",
            "core.autocrlf=false",
            "-c",
            "commit.gpgsign=false",
            *arguments,
        ],
        cwd=repo,
        check=True,
        capture_output=True,
    )


def _repository(tmp_path):
    if not shutil.which("git"):
        pytest.skip("git executable not found")
    repo = tmp_path / "repo"
    _write(repo, _role())
    _git(repo, "init", "-q")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "base")
    _write(repo, _role(labels={OPERATOR: "true"}, rules=NARROWED))
    _git(repo, "commit", "-q", "-am", "head")
    return repo


def _pr_diff(tmp_path, *options):
    repo = _repository(tmp_path)
    out = tmp_path / "out"
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "pr-diff",
            "--repo",
            str(repo),
            "--base-ref",
            "HEAD~1",
            "--head-ref",
            "HEAD",
            "--out",
            str(out),
            *options,
        ],
    )
    return result, out


def test_pr_diff_applies_a_named_key_to_both_sides(tmp_path):
    result, out = _pr_diff(tmp_path, "--aggregation-label-key", OPERATOR)

    assert result.exit_code == 0, result.output
    explained = CliRunner().invoke(app, ["explain", "--diff", str(out / "diff.json")])
    assert (
        f"[HIGH score=6] {READER} (boundary): "
        "node modified: aggregation_labels, rules changed, 1 grant removed"
    ) in explained.output


def test_pr_diff_without_a_named_key_is_scored_as_before(tmp_path):
    result, out = _pr_diff(tmp_path)

    assert result.exit_code == 0, result.output
    explained = CliRunner().invoke(app, ["explain", "--diff", str(out / "diff.json")])
    assert f"[LOW score=1] {READER} (boundary)" in explained.output


def test_pr_diff_rejects_a_named_key_that_cannot_be_a_label_key(tmp_path):
    result, out = _pr_diff(tmp_path, "--aggregation-label-key", "example.*/x")

    assert result.exit_code == 1
    assert "aggregation label key" in result.output
    assert not out.exists()
