"""Kubernetes manifests in JSON files, beside JSON that is none."""

import json

import pytest
import yaml
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.parsers import json_manifests
from boundarydiff.parsers.environments import parse_k8s_environments
from boundarydiff.parsers.k8s import parse_k8s_manifests

SERVICE = {
    "apiVersion": "v1",
    "kind": "Service",
    "metadata": {"name": "web", "namespace": "shop"},
    "spec": {"type": "LoadBalancer", "ports": [{"port": 80}]},
}
UNREAD = "k8s.json_manifest_unreadable"


def scan(root, **files):
    root.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        data = text if isinstance(text, bytes) else text.encode()
        (root / name.replace("__", ".")).write_bytes(data)
    return parse_k8s_manifests(str(root))


def gaps(graph):
    return [(gap.code, gap.file) for gap in graph.coverage.gaps]


@pytest.mark.parametrize(
    "text",
    [
        json.dumps(SERVICE),
        json.dumps(SERVICE, indent="\t"),
        "\ufeff" + json.dumps(SERVICE),
        json.dumps(SERVICE).replace('"apiVersion"', '"\\u0061piVersion"'),
    ],
)
def test_manifest_in_json_is_read(tmp_path, text):
    graph = scan(tmp_path, svc__json=text)
    assert "workload:shop:web" in {node.id for node in graph.nodes}
    assert graph.coverage.inputs == ("svc.json",)
    assert UNREAD not in dict(gaps(graph))


def test_moving_a_manifest_to_json_is_no_change(tmp_path):
    role = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": "a"},
        "rules": [{"x": [1, 1.0, 1.5, 1e3, True, None, "2001-01-01", 2**70]}],
    }
    docs = [SERVICE, role]
    in_yaml = scan(tmp_path / "a", m__yaml=yaml.safe_dump_all(docs))
    items = {"apiVersion": "v1", "kind": "List", "items": docs}
    diff = compute_diff(in_yaml, scan(tmp_path / "b", m__json=json.dumps(items)))
    assert not (diff.added_nodes or diff.removed_nodes)
    assert not (diff.added_edges or diff.removed_edges)


def test_several_documents_in_one_file(tmp_path):
    other = {**SERVICE, "metadata": {"name": "b", "namespace": "shop"}}
    text = f"{json.dumps(SERVICE)}\n{json.dumps(other)}\n"
    graph = scan(tmp_path, m__json=text)
    assert {"workload:shop:web", "workload:shop:b"} <= {n.id for n in graph.nodes}


def test_yaml_in_a_json_file_is_read(tmp_path):
    # kubectl reads a file that does not open an object as YAML.
    graph = scan(tmp_path, m__json=yaml.safe_dump(SERVICE))
    assert "workload:shop:web" in {node.id for node in graph.nodes}


@pytest.mark.parametrize(
    "text",
    [
        '{"name": "app", "version": "1.0.0"}',
        "[]",
        "5",
        "",
        "not json",
        '{"a": ',
        b"\xff\xfe\x00",
        '{"apiVersion": 1, "kind": "Service"}',
        '{"apiVersion": "v1", "kind": 5}',
        '{"properties": {"apiVersion": {}, "kind": {}}}',
        '[{"apiVersion": "v1", "kind": "Service"}]',
        '{"kind": "Service", "metadata": {}}',
        "{" * 5000,
        '{"n": ' + "1" * 5000 + "}",
    ],
    ids=range(14),
)
def test_other_json_is_passed_over(tmp_path, text):
    graph = scan(tmp_path, package__json=text)
    assert graph.nodes == []
    assert graph.coverage.gaps == () and graph.coverage.inputs == ()


@pytest.mark.parametrize(
    "text",
    [
        json.dumps(SERVICE)[:-1],
        json.dumps(SERVICE).replace("80", "{{ .Values.port }}"),
        json.dumps(SERVICE).replace("80", "NaN"),
        json.dumps(SERVICE).encode() + b"\xff",
        json.dumps(SERVICE) + " x",
        '{"apiVersion": "v1", "kind": "a", "x": ' + "[" * 100_000,
    ],
    ids=range(6),
)
def test_manifest_that_cannot_be_read_is_a_gap(tmp_path, text):
    graph = scan(tmp_path, svc__json=text)
    assert graph.nodes == []
    assert gaps(graph) == [(UNREAD, "svc.json")]
    assert graph.coverage.inputs == ("svc.json",)


def test_large_file_is_a_gap_only_when_it_looks_like_a_manifest(tmp_path, monkeypatch):
    monkeypatch.setattr(json_manifests, "MAX_SOURCE_BYTES", 200)
    filler = " " * 300
    assert gaps(scan(tmp_path / "a", lock__json='{"a": 1}' + filler)) == []
    large = json.dumps(SERVICE) + filler
    assert gaps(scan(tmp_path / "b", svc__json=large)) == [(UNREAD, "svc.json")]
    # The words can stand on both sides of a part that is read at once.
    monkeypatch.setattr(json_manifests, "CHUNK", 16)
    assert gaps(scan(tmp_path / "c", svc__json=large)) == [(UNREAD, "svc.json")]


def test_link_is_a_gap(tmp_path):
    (tmp_path / "scan").mkdir()
    (tmp_path / "svc.json").write_text(json.dumps(SERVICE), encoding="utf-8")
    try:
        (tmp_path / "scan" / "svc.json").symlink_to(tmp_path / "svc.json")
    except OSError:
        pytest.skip("this account cannot create symbolic links")
    graph = parse_k8s_manifests(str(tmp_path / "scan"))
    assert graph.nodes == [] and gaps(graph) == [(UNREAD, "svc.json")]


@pytest.mark.parametrize("name", ["main.tf.json", "main.tofu.json", "x.tfvars.json"])
def test_terraform_json_is_not_a_manifest(tmp_path, name):
    (tmp_path / name).write_text(json.dumps(SERVICE), encoding="utf-8")
    graph = parse_k8s_manifests(str(tmp_path))
    assert graph.nodes == [] and graph.coverage.inputs == ()


def test_malformed_resource_in_json_names_its_file(tmp_path):
    with pytest.raises(ValueError, match="svc.json: invalid Kubernetes resource"):
        scan(tmp_path, svc__json=json.dumps({**SERVICE, "spec": "text"}))


def test_manifest_of_an_environment(tmp_path):
    scan(tmp_path / "dev", svc__json=json.dumps(SERVICE))
    graph = parse_k8s_environments(str(tmp_path), ["dev"])
    assert "workload:dev/shop:web" in {node.id for node in graph.nodes}


def test_unreadable_manifest_is_reported_once_with_environments(tmp_path):
    scan(tmp_path / "dev", svc__json=json.dumps(SERVICE)[:-1])
    graph = parse_k8s_environments(str(tmp_path), ["dev"])
    assert gaps(graph) == [(UNREAD, "dev/svc.json")]


def test_excluded_json_file_is_recorded(tmp_path):
    root = tmp_path / "in"
    root.mkdir()
    (root / "svc.json").write_text(json.dumps(SERVICE), encoding="utf-8")
    result = CliRunner().invoke(
        app,
        ["scan", "--path", str(root), "--out", str(tmp_path / "out")]
        + ["--exclude", "svc.json", "--format", "json"],
    )
    assert result.exit_code == 0, result.output
    graph = json.loads((tmp_path / "out" / "boundaries.json").read_text("utf-8"))
    assert graph["coverage"]["excluded"] == ["svc.json"]
    assert graph["coverage"]["excluded_inputs"] == ["svc.json"]


def test_mark_at_the_start_of_several_objects(tmp_path):
    other = {**SERVICE, "metadata": {"name": "api", "namespace": "shop"}}
    text = "\ufeff" + json.dumps(SERVICE) + "\n" + json.dumps(other)
    graph = scan(tmp_path, svc__json=text)
    assert {"workload:shop:web", "workload:shop:api"} <= {n.id for n in graph.nodes}


def test_long_integer_in_json_is_read(tmp_path):
    text = json.dumps(SERVICE).replace("80", "80, " + '"x": ' + "9" * 6000)
    assert UNREAD not in dict(gaps(scan(tmp_path, svc__json=text)))


def test_yaml_in_a_json_file_that_cannot_be_read_is_a_gap(tmp_path):
    graph = scan(tmp_path, svc__json="apiVersion: v1\nkind: [Service")
    assert gaps(graph) == [(UNREAD, "svc.json")]


@pytest.mark.parametrize("before", range(12))
def test_name_across_two_parts_of_a_large_file(tmp_path, monkeypatch, before):
    monkeypatch.setattr(json_manifests, "MAX_SOURCE_BYTES", 8)
    monkeypatch.setattr(json_manifests, "CHUNK", 12)
    text = " " * before + '{"kind": 1, "apiVersion": 2}'
    assert gaps(scan(tmp_path, svc__json=text)) == [(UNREAD, "svc.json")]
