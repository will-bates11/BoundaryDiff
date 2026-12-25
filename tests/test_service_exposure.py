"""A Kubernetes Service can expose a workload outside the cluster by itself."""

from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.model.boundary import EdgeType, ExposureState
from boundarydiff.parsers.k8s import parse_k8s_manifests

EXAMPLE_POLICY = Path(__file__).resolve().parents[1] / "examples" / "policy.yaml"
TARGET = "workload:prod:admin"
AWS = "service.beta.kubernetes.io/aws-load-balancer-"


def _manifest(spec="", annotations=None):
    lines = ["apiVersion: v1", "kind: Service", "metadata:", "  name: admin"]
    lines.append("  namespace: prod")
    if annotations:
        lines.append("  annotations:")
        lines.extend(f'    {key}: "{value}"' for key, value in annotations.items())
    lines.extend(["spec:", "  selector: {app: admin}", "  ports: [{port: 443}]"])
    lines.extend(f"  {line}" for line in spec.splitlines())
    return "\n".join(lines) + "\n"


def _graph(tmp_path, spec="", annotations=None):
    (tmp_path / "svc.yaml").write_text(_manifest(spec, annotations), encoding="utf-8")
    return parse_k8s_manifests(str(tmp_path))


def _exposures(graph):
    """Source node and exposure state of each relationship reaching the Service."""
    edges = [edge for edge in graph.edges if edge.to_node == TARGET]
    assert all(edge.type == EdgeType.CALLS for edge in edges)
    return sorted((edge.from_node, edge.exposure.state) for edge in edges)


def _gap_codes(graph):
    return sorted({gap.code for gap in graph.coverage.gaps})


@pytest.mark.parametrize(
    "spec",
    [
        "",
        "type: ClusterIP",
        "clusterIP: None",
        "type: ExternalName\nexternalName: x.test",
    ],
)
def test_cluster_internal_service_has_no_exposure_relationship(tmp_path, spec):
    graph = _graph(tmp_path, spec)
    assert _exposures(graph) == []
    assert _gap_codes(graph) == []
    assert [node.id for node in graph.nodes] == [TARGET]


@pytest.mark.parametrize(
    "annotations",
    [
        None,
        {AWS + "scheme": "internet-facing"},
        {AWS + "internal": "false"},
        {"networking.gke.io/load-balancer-type": "External"},
    ],
)
def test_load_balancer_service_is_public_unless_declared_internal(
    tmp_path, annotations
):
    graph = _graph(tmp_path, "type: LoadBalancer", annotations)
    assert _exposures(graph) == [("endpoint:public", ExposureState.PUBLIC)]
    assert _gap_codes(graph) == []


@pytest.mark.parametrize(
    "annotations",
    [
        {AWS + "scheme": "internal"},
        {AWS + "internal": "true"},
        {"service.beta.kubernetes.io/azure-load-balancer-internal": "true"},
        {"networking.gke.io/load-balancer-type": "Internal"},
        {"cloud.google.com/load-balancer-type": "Internal"},
    ],
)
def test_internal_load_balancer_service_has_no_exposure_relationship(
    tmp_path, annotations
):
    graph = _graph(tmp_path, "type: LoadBalancer", annotations)
    assert _exposures(graph) == []
    assert _gap_codes(graph) == []


@pytest.mark.parametrize(
    ("spec", "annotations"),
    [
        ("type: LoadBalancer", {AWS + "scheme": "sometimes"}),
        # Contradictory declarations do not establish a scheme.
        (
            "type: LoadBalancer",
            {AWS + "scheme": "internet-facing", AWS + "internal": "true"},
        ),
        # A dedicated controller chooses its own default scheme.
        ("type: LoadBalancer\nloadBalancerClass: service.k8s.aws/nlb", None),
        ("type: LoadBalancer", {AWS + "type": "external"}),
        ("type: NodePort", None),
        ("externalIPs: [198.51.100.7]", None),
    ],
)
def test_unestablished_service_exposure_is_unknown_and_a_coverage_gap(
    tmp_path, spec, annotations
):
    graph = _graph(tmp_path, spec, annotations)
    assert _exposures(graph) == [("endpoint:public", ExposureState.UNKNOWN)]
    assert _gap_codes(graph) == ["k8s.service_exposure_unknown"]


def test_source_ranges_replace_the_public_source(tmp_path):
    graph = _graph(
        tmp_path,
        "type: LoadBalancer\nloadBalancerSourceRanges: [10.0.0.0/8, 203.0.113.0/24]",
    )
    assert _exposures(graph) == [
        ("endpoint:cidr:10.0.0.0/8", ExposureState.PRIVATE),
        ("endpoint:cidr:203.0.113.0/24", ExposureState.UNKNOWN),
    ]
    assert _gap_codes(graph) == []


def test_world_source_range_is_public(tmp_path):
    graph = _graph(
        tmp_path, "type: LoadBalancer\nloadBalancerSourceRanges: [0.0.0.0/0]"
    )
    assert _exposures(graph) == [("endpoint:cidr:0.0.0.0/0", ExposureState.PUBLIC)]


def test_invalid_source_range_names_the_manifest(tmp_path):
    with pytest.raises(ValueError, match="svc.yaml: invalid Kubernetes resource shape"):
        _graph(tmp_path, "type: LoadBalancer\nloadBalancerSourceRanges: [not-a-cidr]")


def test_exposed_ports_are_part_of_the_relationship(tmp_path):
    graph = _graph(tmp_path, "type: LoadBalancer")
    (edge,) = [edge for edge in graph.edges if edge.to_node == TARGET]
    assert edge.reason == "Service type LoadBalancer exposes ports 443/TCP"
    assert edge.evidence[0].file == "svc.yaml"
    assert edge.evidence[0].resource_name == "admin"


def _gate(tmp_path, base, head):
    runner = CliRunner()
    for side, (spec, annotations) in (("base", base), ("head", head)):
        source = tmp_path / f"{side}-src"
        source.mkdir()
        (source / "svc.yaml").write_text(_manifest(spec, annotations), encoding="utf-8")
        scan = runner.invoke(
            app, ["scan", "--path", str(source), "--out", str(tmp_path / side)]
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
    return runner.invoke(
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


def test_example_policy_blocks_a_service_that_becomes_a_load_balancer(tmp_path):
    result = _gate(tmp_path, ("type: ClusterIP", None), ("type: LoadBalancer", None))
    assert result.exit_code == 1, result.output
    assert f"New public ingress: endpoint:public -> {TARGET}" in result.output
    assert "rule no_new_public_ingress" in result.output


def test_example_policy_blocks_a_service_that_becomes_a_node_port(tmp_path):
    result = _gate(tmp_path, ("type: ClusterIP", None), ("type: NodePort", None))
    assert result.exit_code == 1, result.output
    assert f"Unknown ingress exposure: endpoint:public -> {TARGET}" in result.output


def test_example_policy_allows_an_internal_load_balancer(tmp_path):
    result = _gate(
        tmp_path,
        ("type: ClusterIP", None),
        ("type: LoadBalancer", {AWS + "scheme": "internal"}),
    )
    assert result.exit_code == 0, result.output
