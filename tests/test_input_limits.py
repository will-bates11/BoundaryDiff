"""A small input cannot make a scan or a diff that is very large or slow.

What is scanned can come from someone who wants the gate to fail or to hang.
Each of these inputs is short, and once took minutes or hundreds of megabytes.
"""

import json
import re
import time
import tracemalloc

import pytest
import yaml
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model import artifacts
from boundarydiff.model.boundary import BoundaryGraph, Node, NodeType
from boundarydiff.parsers import limits
from boundarydiff.parsers.domain_access import is_star
from boundarydiff.parsers.iam_datastores import (
    INTERPOLATED,
    Declarations,
    _covers_under,
    _matches,
    _may_match_inside,
    _may_match_under,
    without_expressions,
)
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.parsers.manifest_yaml import MAX_REPEATED, _repeated
from boundarydiff.parsers.terraform import literal_name
from boundarydiff.render import json as artifact_files
from boundarydiff.render.json import render_json, write_artifact

ROLE = """apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: r}
"""


def scan(tmp_path, *documents, **options):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "a.yaml").write_text("\n---\n".join(documents), encoding="utf-8")
    return parse_k8s_manifests(str(tmp_path), **options)


def workload(name, namespace="shop"):
    return (
        f"apiVersion: apps/v1\nkind: Deployment\n"
        f"metadata: {{name: {name}, namespace: {namespace}}}\n"
        f"spec:\n  selector: {{matchLabels: {{app: {name}}}}}\n"
        f"  template:\n    metadata: {{labels: {{app: {name}}}}}\n"
        "    spec: {automountServiceAccountToken: false, "
        "containers: [{name: c, image: nginx}]}"
    )


# YAML aliases.


def nested(levels, start="[get]", step="[{}]"):
    lines = [f"x-a0: &a0 {start}"]
    for level in range(1, levels + 1):
        repeated = ", ".join([f"*a{level - 1}"] * 10)
        lines.append(f"x-a{level}: &a{level} {step.format(repeated)}")
    return "\n".join(lines) + f"\nrules: *a{levels}\n"


@pytest.mark.parametrize("levels", [6, 9, 2000])
def test_aliases_that_multiply_are_refused(tmp_path, levels):
    started = time.perf_counter()
    with pytest.raises(ValueError, match=r"a\.yaml: YAML aliases repeat more than"):
        scan(tmp_path, ROLE + nested(levels))
    assert time.perf_counter() - started < 5


def test_merge_keys_that_multiply_are_refused(tmp_path):
    lines = ["k0: &k0 {a: 1, b: 2}"]
    for level in range(1, 9):
        repeated = ", ".join([f"*k{level - 1}"] * 10)
        lines.append(f"k{level}: &k{level}\n  <<: [{repeated}]")
    with pytest.raises(ValueError, match="YAML aliases repeat more than"):
        scan(tmp_path, "\n".join(lines))


def test_long_text_that_is_repeated_is_refused(tmp_path):
    text = f"x-t: &t {'v' * 100_000}\nrules: [{', '.join(['*t'] * 60)}]"
    with pytest.raises(ValueError, match="YAML aliases repeat more than"):
        scan(tmp_path, ROLE + text)


def test_aliases_of_every_document_of_a_file_count(tmp_path):
    document = ROLE + nested(4)
    assert scan(tmp_path / "a", document).nodes
    with pytest.raises(ValueError, match="YAML aliases repeat more than"):
        scan(tmp_path / "b", *[document] * 20)


def test_only_what_is_repeated_counts():
    leaf = yaml.ScalarNode("tag", "v" * 68)
    once = yaml.SequenceNode("tag", [yaml.ScalarNode("tag", "v") for _ in range(9)])
    assert _repeated(once) == 0
    assert _repeated(yaml.SequenceNode("tag", [leaf, leaf, leaf])) == 200

    # A number that doubles thousands of times would itself be too large.
    node = leaf
    for _ in range(5000):
        node = yaml.SequenceNode("tag", [node, node])
    assert _repeated(node) == MAX_REPEATED + 1


def test_ordinary_aliases_and_large_files_are_read(tmp_path):
    rule = '{apiGroups: [""], resources: [pods], verbs: [get]}'
    aliased = f"x-rule: &rule {rule}\nrules: [{', '.join(['*rule'] * 500)}]"
    written = f"rules: [{', '.join([rule] * 5000)}]"
    for text, count in ((aliased, 500), (written, 5000)):
        (node,) = scan(tmp_path / str(count), ROLE + text).nodes
        assert len(node.metadata["rules"]) == count


def test_value_that_contains_itself_is_still_named(tmp_path):
    with pytest.raises(ValueError, match="invalid Kubernetes resource shape"):
        scan(tmp_path, ROLE + "rules: &r [*r, *r]")


# The size of an artifact.


def test_scan_does_not_write_what_diff_refuses(tmp_path, monkeypatch):
    graph = scan(tmp_path / "in", *(workload(f"w{n}") for n in range(20)))
    render_json(graph, str(tmp_path))
    written = (tmp_path / "boundaries.json").read_bytes()

    monkeypatch.setattr(artifact_files, "MAX_ARTIFACT_BYTES", len(written))
    monkeypatch.setattr(artifacts, "MAX_ARTIFACT_BYTES", len(written))
    render_json(graph, str(tmp_path))
    artifacts.load_object(tmp_path / "boundaries.json")

    monkeypatch.setattr(artifact_files, "MAX_ARTIFACT_BYTES", len(written) - 1)
    with pytest.raises(ValueError, match="boundaries.json would exceed the 64 MiB"):
        render_json(graph, str(tmp_path))
    # An earlier artifact stays, and no part of the new one.
    assert (tmp_path / "boundaries.json").read_bytes() == written
    assert sorted(item.name for item in tmp_path.iterdir()) == ["boundaries.json", "in"]


def test_writing_ends_once_the_limit_is_reached(tmp_path, monkeypatch):
    monkeypatch.setattr(artifact_files, "MAX_ARTIFACT_BYTES", 1000)

    def endless():
        for number in range(10_000):
            assert number < 1000
            yield number

    class Records(list):
        def __iter__(self):
            return endless()

        def __len__(self):
            return 1

    with pytest.raises(ValueError, match="would exceed"):
        write_artifact(tmp_path / "x.json", {"records": Records([1])})


@pytest.mark.parametrize("command", ["scan", "diff"])
def test_command_says_that_the_output_is_too_large(tmp_path, monkeypatch, command):
    scan(tmp_path / "in", workload("w"))
    render_json(BoundaryGraph([], []), str(tmp_path))
    monkeypatch.setattr(artifact_files, "MAX_ARTIFACT_BYTES", 10)
    given = {
        "scan": ["--path", str(tmp_path / "in")],
        "diff": ["--base", str(tmp_path), "--head", str(tmp_path)],
    }
    out = ["--out", str(tmp_path / "out")]
    result = CliRunner().invoke(app, [command, *given[command], *out])

    assert result.exit_code == 1
    assert "would exceed the 64 MiB artifact limit" in result.output
    assert list((tmp_path / "out").iterdir()) == []


# Relationships.


def every_pod(kind):
    if kind == "NetworkPolicy":
        return (
            "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n"
            "metadata: {name: same, namespace: shop}\n"
            "spec: {podSelector: {}, policyTypes: [Ingress], "
            "ingress: [{from: [{podSelector: {}}]}]}"
        )
    return (
        "apiVersion: policy.networking.k8s.io/v1alpha1\nkind: AdminNetworkPolicy\n"
        "metadata: {name: same}\n"
        "spec: {priority: 5, subject: {namespaces: {}}, ingress: "
        "[{name: a, action: Allow, from: [{namespaces: {}}]}]}"
    )


@pytest.mark.parametrize("kind", ["NetworkPolicy", "AdminNetworkPolicy"])
def test_policy_with_too_many_relationships_is_refused(tmp_path, monkeypatch, kind):
    documents = [every_pod(kind), *(workload(f"w{n}") for n in range(10))]
    monkeypatch.setattr(limits, "MAX_RELATIONSHIPS", 100)
    assert len(scan(tmp_path / "a", *documents).edges) == 100

    monkeypatch.setattr(limits, "MAX_RELATIONSHIPS", 99)
    message = rf"a\.yaml: {kind} same gives more than 99 relationships"
    with pytest.raises(ValueError, match=message):
        scan(tmp_path / "b", *documents)


def test_rules_of_a_policy_count_together(tmp_path, monkeypatch):
    peers = "{from: [{podSelector: {}}]}"
    twice = every_pod("NetworkPolicy").replace(peers, f"{peers}, {peers}")
    monkeypatch.setattr(limits, "MAX_RELATIONSHIPS", 30)
    with pytest.raises(ValueError, match="gives more than 30 relationships"):
        scan(tmp_path, twice, *(workload(f"w{n}") for n in range(4)))


def route(listeners, hostnames, backends):
    ports = ", ".join(
        f"{{name: l{n}, port: {1000 + n}, protocol: HTTP}}" for n in range(listeners)
    )
    hosts = ", ".join(f"h{n}.example.com" for n in range(hostnames))
    named = ", ".join(f"{{name: s{n}, port: 80}}" for n in range(backends))
    return (
        "apiVersion: gateway.networking.k8s.io/v1\nkind: Gateway\n"
        "metadata: {name: edge, namespace: shop}\n"
        f"spec: {{gatewayClassName: x, listeners: [{ports}]}}",
        "apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\n"
        "metadata: {name: web, namespace: shop}\n"
        f"spec: {{parentRefs: [{{name: edge}}], hostnames: [{hosts}], "
        f"rules: [{{backendRefs: [{named}]}}]}}",
    )


def test_listeners_do_not_multiply_the_relationships(tmp_path):
    started = time.perf_counter()
    graph = scan(tmp_path, *route(200, 60, 60))

    assert len(graph.edges) == 3600
    assert time.perf_counter() - started < 5


def test_listeners_of_a_route_are_merged_before_the_relationships(monkeypatch):
    from boundarydiff.parsers import gateway_api

    built = []
    edge = gateway_api.Edge
    monkeypatch.setattr(
        gateway_api, "Edge", lambda **given: built.append(1) or edge(**given)
    )
    test_route = [yaml.safe_load(text) for text in route(5, 2, 2)]
    resources = gateway_api.GatewayResources()
    resources.gateways["shop", "edge"] = {"doc": test_route[0], "file": "a.yaml"}
    record = {"kind": "HTTPRoute", "namespace": "shop", "name": "web"}
    gateway_api.route_graph(
        {**record, "file": "a.yaml", "doc": test_route[1]},
        resources,
        lambda name, namespace: None,
    )
    assert len(built) == 4


def test_route_with_too_many_relationships_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(limits, "MAX_ROUTE_RELATIONSHIPS", 12)
    assert len(scan(tmp_path / "a", *route(3, 3, 4)).edges) == 12

    message = r"a\.yaml: HTTPRoute web gives more than 12 relationships"
    with pytest.raises(ValueError, match=message):
        scan(tmp_path / "b", *route(3, 3, 5))


def test_backend_that_is_named_again_adds_no_relationship(tmp_path, monkeypatch):
    monkeypatch.setattr(limits, "MAX_ROUTE_RELATIONSHIPS", 4)
    gateway, web = route(1, 2, 2)
    rule = "{backendRefs: [{name: s0, port: 80}, {name: s1, port: 80}]}"
    assert rule in web
    graph = scan(tmp_path, gateway, web.replace(rule, f"{rule}, {rule}"))
    assert len(graph.edges) == 4


def test_parents_of_a_route_count_together(tmp_path, monkeypatch):
    monkeypatch.setattr(limits, "MAX_ROUTE_RELATIONSHIPS", 7)
    gateway, web = route(1, 2, 2)
    other = gateway.replace("name: edge", "name: other")
    web = web.replace("[{name: edge}]", "[{name: edge}, {name: other}]")
    with pytest.raises(ValueError, match="gives more than 7 relationships"):
        scan(tmp_path, gateway, other, web)


# Isolated workloads that are renamed.


def isolated(prefix, count, state, namespace="shop"):
    return [
        Node(
            f"workload:{namespace}:{prefix}{number:04}",
            NodeType.WORKLOAD,
            prefix,
            {"network_isolation": {"ingress": state, "egress": state}},
        )
        for number in range(count)
    ]


def renamed(count):
    base = BoundaryGraph(isolated("a", count, "isolated"), [])
    head = BoundaryGraph(isolated("b", count, "unrestricted"), [])
    diff = compute_diff(base, head)
    return assess_diff_risk(diff, head)["findings"]


def test_renamed_workloads_name_a_few_and_count_the_rest():
    (reason,) = {item["reason"] for item in renamed(8)}
    names = ", ".join(f"workload:shop:a{number:04}" for number in range(5))
    assert reason == (
        "NetworkPolicy isolation not replaced: ingress is unrestricted, "
        f"egress is unrestricted, removed {names} and 3 more was isolated"
    )


def test_renaming_many_workloads_is_not_slow_or_large():
    started = time.perf_counter()
    findings = renamed(3000)

    assert len(findings) == 3000
    assert len(json.dumps(findings)) < 3_000_000
    assert time.perf_counter() - started < 5


def test_each_new_workload_is_compared_with_its_own_namespace_and_state():
    base = BoundaryGraph(
        isolated("a", 1, "isolated") + isolated("c", 1, "unknown", "ops"), []
    )
    head = BoundaryGraph(
        isolated("b", 1, "unknown")
        + isolated("d", 1, "unrestricted")
        + isolated("e", 1, "unknown", "ops")
        + isolated("f", 1, "unrestricted", "ops")
        + isolated("g", 1, "unrestricted", "new"),
        [],
    )
    findings = assess_diff_risk(compute_diff(base, head), head)["findings"]
    reasons = {item["id"].rsplit(":", 1)[1][0]: item["reason"] for item in findings}

    assert "ingress is unknown" in reasons["b"] and "shop:a0000" in reasons["b"]
    assert "ingress is unrestricted" in reasons["d"]
    assert reasons["e"] == reasons["g"] == "new node introduced"
    assert "ingress is unrestricted" in reasons["f"] and "ops:c0000" in reasons["f"]


# Patterns and expressions.


@pytest.mark.parametrize(
    "check", [_matches, _may_match_under, _may_match_inside, _covers_under]
)
def test_run_of_stars_reads_like_one_star(check):
    for pattern in ("*", "a*", "*/x", "a*b", "a/*", "a/?*", "ab"):
        for text in ("a/", "ab", "a/x", "b"):
            long = pattern.replace("*", "*" * 7)
            assert check(long, text, Declarations([])) == check(
                pattern, text, Declarations([])
            )

    started = time.perf_counter()
    check("a" + "*" * 20_000 + "b", "a" * 60, Declarations([]))
    assert time.perf_counter() - started < 1


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("plain", "plain"),
        ("a${b}c", "a!c"),
        ("${a{b}c${d}}-{e}", "!-!"),
        ("$${x}", "$!"),
        ("{a", "{a"),
        ("a}", "a}"),
        ("{a{b}", "{a!"),
        ("a}{b}", "a}!"),
        ("$5 {", "$5 {"),
    ],
)
def test_expressions_are_taken_out(text, expected):
    assert without_expressions(text, "!") == expected


def test_deeply_nested_braces_are_read_in_time():
    nesting = "{" * 50_000 + "}" * 50_000
    started = time.perf_counter()

    assert without_expressions(nesting, INTERPOLATED) == INTERPOLATED
    assert literal_name(f"role/${nesting}", re.compile("role/(.+)$")) == ""
    assert is_star(f"${nesting}") is None
    assert time.perf_counter() - started < 2


def test_copy_of_shared_values_takes_no_more_than_it_writes(tmp_path):
    tracemalloc.start()
    with pytest.raises(ValueError):
        scan(tmp_path, ROLE + nested(8))
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 50_000_000
