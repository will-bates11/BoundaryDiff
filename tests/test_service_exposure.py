"""A Kubernetes Service can expose a workload outside the cluster by itself."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.model.boundary import EdgeType, ExposureState, NodeType
from boundarydiff.parsers.k8s import parse_k8s_manifests

EXAMPLE_POLICY = Path(__file__).resolve().parents[1] / "examples" / "policy.yaml"
TARGET = "workload:prod:admin"
AWS = "service.beta.kubernetes.io/aws-load-balancer-"
AZURE = "service.beta.kubernetes.io/azure-load-balancer-internal"
GKE = "networking.gke.io/load-balancer-type"
GKE_LEGACY = "cloud.google.com/load-balancer-type"
# Each provider with an annotation that declares its balancer internal.
INTERNAL = [
    ("aws", {AWS + "scheme": "internal"}),
    ("aws", {AWS + "internal": "true"}),
    ("azure", {AZURE: "true"}),
    ("gke", {GKE: "Internal"}),
    ("gke", {GKE_LEGACY: "Internal"}),
]
EXTERNAL = [
    ("aws", {AWS + "scheme": "internet-facing"}),
    ("aws", {AWS + "internal": "false"}),
    ("azure", {AZURE: "false"}),
    ("gke", {GKE: "External"}),
    ("gke", {GKE_LEGACY: "External"}),
]
PROVIDERS = ("aws", "azure", "gke")
PRIVATE = [("endpoint:private", ExposureState.PRIVATE)]
PUBLIC = [("endpoint:public", ExposureState.PUBLIC)]
UNKNOWN = [("endpoint:public", ExposureState.UNKNOWN)]


def _manifest(spec="", annotations=None):
    lines = ["apiVersion: v1", "kind: Service", "metadata:", "  name: admin"]
    lines.append("  namespace: prod")
    if annotations:
        lines.append("  annotations:")
        lines.extend(f'    {key}: "{value}"' for key, value in annotations.items())
    lines.extend(["spec:", "  selector: {app: admin}", "  ports: [{port: 443}]"])
    lines.extend(f"  {line}" for line in spec.splitlines())
    return "\n".join(lines) + "\n"


def _graph(tmp_path, spec="", annotations=None, provider=None):
    (tmp_path / "svc.yaml").write_text(_manifest(spec, annotations), encoding="utf-8")
    if provider is None:
        return parse_k8s_manifests(str(tmp_path))
    return parse_k8s_manifests(str(tmp_path), provider=provider)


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
    ],
)
def test_cluster_internal_service_has_no_exposure_relationship(tmp_path, spec):
    graph = _graph(tmp_path, spec)
    assert _exposures(graph) == []
    assert _gap_codes(graph) == []
    assert [node.id for node in graph.nodes] == [TARGET]


def test_external_name_service_has_no_exposure_relationship(tmp_path):
    graph = _graph(tmp_path, "type: ExternalName\nexternalName: x.test")
    assert _exposures(graph) == []
    assert _gap_codes(graph) == []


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
def test_internal_load_balancer_service_is_private_exposure(tmp_path, annotations):
    """Without a provider, an internal annotation of any provider is accepted."""
    graph = _graph(tmp_path, "type: LoadBalancer", annotations)
    assert _exposures(graph) == PRIVATE
    assert _gap_codes(graph) == []


def test_internal_load_balancer_is_reached_from_the_surrounding_network(tmp_path):
    graph = _graph(tmp_path, "type: LoadBalancer", {AWS + "scheme": "internal"})

    nodes = {node.id: node for node in graph.nodes}
    assert sorted(nodes) == ["endpoint:private", TARGET]
    assert nodes["endpoint:private"].type == NodeType.ENDPOINT
    assert nodes["endpoint:private"].name == "private"
    (edge,) = graph.edges
    assert edge.reason == "Service type LoadBalancer exposes ports 443/TCP"
    assert edge.exposure.basis == "Service type LoadBalancer with an internal scheme"
    assert edge.evidence[0].file == "svc.yaml"
    assert edge.evidence[0].resource_name == "admin"


def test_source_ranges_of_an_internal_load_balancer_are_private(tmp_path):
    """The balancer has no public address, so no range reaches it from outside."""
    graph = _graph(
        tmp_path,
        "type: LoadBalancer\nloadBalancerSourceRanges: [10.0.0.0/8, 203.0.113.0/24]",
        {AWS + "scheme": "internal"},
    )

    assert _exposures(graph) == [
        ("endpoint:cidr:10.0.0.0/8", ExposureState.PRIVATE),
        ("endpoint:cidr:203.0.113.0/24", ExposureState.PRIVATE),
    ]
    assert {edge.exposure.basis for edge in graph.edges} == {
        "Service loadBalancerSourceRanges 10.0.0.0/8 with an internal scheme",
        "Service loadBalancerSourceRanges 203.0.113.0/24 with an internal scheme",
    }
    assert _gap_codes(graph) == []


@pytest.mark.parametrize("cidr", ["0.0.0.0/0", "::/0"])
def test_world_source_range_of_an_internal_load_balancer_is_the_private_network(
    tmp_path, cidr
):
    graph = _graph(
        tmp_path,
        f'type: LoadBalancer\nloadBalancerSourceRanges: ["{cidr}"]',
        {AWS + "scheme": "internal"},
    )

    assert _exposures(graph) == PRIVATE
    assert "endpoint:public" not in {node.id for node in graph.nodes}


def test_world_source_ranges_of_an_internal_load_balancer_are_one_relationship(
    tmp_path,
):
    graph = _graph(
        tmp_path,
        'type: LoadBalancer\nloadBalancerSourceRanges: [0.0.0.0/0, "::/0", 10.0.0.0/8]',
        {AWS + "scheme": "internal"},
    )

    assert sorted((edge.from_node, edge.exposure.basis) for edge in graph.edges) == [
        (
            "endpoint:cidr:10.0.0.0/8",
            "Service loadBalancerSourceRanges 10.0.0.0/8 with an internal scheme",
        ),
        (
            "endpoint:private",
            "Service loadBalancerSourceRanges 0.0.0.0/0, ::/0 with an internal scheme",
        ),
    ]
    assert {edge.exposure.state for edge in graph.edges} == {ExposureState.PRIVATE}


def test_invalid_source_range_of_an_internal_load_balancer_names_the_manifest(
    tmp_path,
):
    with pytest.raises(ValueError, match="svc.yaml: invalid Kubernetes resource shape"):
        _graph(
            tmp_path,
            "type: LoadBalancer\nloadBalancerSourceRanges: [not-a-cidr]",
            {AWS + "scheme": "internal"},
        )


# A provider is named: only its own annotations establish a scheme.


@pytest.mark.parametrize("provider,annotations", INTERNAL)
def test_internal_annotation_of_the_named_provider_is_private(
    tmp_path, provider, annotations
):
    graph = _graph(tmp_path, "type: LoadBalancer", annotations, provider)
    assert _exposures(graph) == PRIVATE
    assert _gap_codes(graph) == []


@pytest.mark.parametrize("provider,annotations", EXTERNAL)
def test_external_annotation_of_the_named_provider_is_public(
    tmp_path, provider, annotations
):
    graph = _graph(tmp_path, "type: LoadBalancer", annotations, provider)
    assert _exposures(graph) == PUBLIC
    assert _gap_codes(graph) == []


@pytest.mark.parametrize(
    "provider,annotations",
    [
        (provider, annotations)
        for provider in PROVIDERS
        for owner, annotations in INTERNAL
        if owner != provider
    ],
)
def test_internal_annotation_of_another_provider_is_unknown_exposure(
    tmp_path, provider, annotations
):
    """The cluster ignores it and creates the balancer its default calls for."""
    graph = _graph(tmp_path, "type: LoadBalancer", annotations, provider)

    assert _exposures(graph) == UNKNOWN
    assert _gap_codes(graph) == ["k8s.service_exposure_unknown"]
    (gap,) = graph.coverage.gaps
    assert (gap.file, gap.resource) == ("svc.yaml", "admin")
    assert gap.message == (
        "Service declares an internal load balancer with an annotation "
        f"that provider {provider} does not read"
    )
    (edge,) = graph.edges
    assert edge.exposure.basis == gap.message


@pytest.mark.parametrize(
    "provider,annotations",
    [
        (provider, annotations)
        for provider in PROVIDERS
        for owner, annotations in EXTERNAL
        if owner != provider
    ],
)
def test_external_annotation_of_another_provider_changes_nothing(
    tmp_path, provider, annotations
):
    graph = _graph(tmp_path, "type: LoadBalancer", annotations, provider)
    assert _exposures(graph) == PUBLIC
    assert _gap_codes(graph) == []


@pytest.mark.parametrize("provider", PROVIDERS)
def test_load_balancer_without_annotations_is_public_for_every_provider(
    tmp_path, provider
):
    graph = _graph(tmp_path, "type: LoadBalancer", None, provider)
    assert _exposures(graph) == PUBLIC
    assert _gap_codes(graph) == []


@pytest.mark.parametrize(
    "provider,annotations,expected",
    [
        # The provider's own declaration decides, whatever another one says.
        ("aws", {AWS + "scheme": "internal", AZURE: "true"}, PRIVATE),
        ("aws", {AWS + "scheme": "internal", GKE: "External"}, PRIVATE),
        ("aws", {AWS + "scheme": "internet-facing", AZURE: "true"}, PUBLIC),
        ("azure", {AZURE: "false", AWS + "scheme": "internal"}, PUBLIC),
        ("gke", {GKE: "Internal", AWS + "internal": "false"}, PRIVATE),
        # Its own declarations still have to agree and to be recognized.
        ("aws", {AWS + "scheme": "internet-facing", AWS + "internal": "true"}, UNKNOWN),
        ("gke", {GKE: "Internal", GKE_LEGACY: "External"}, UNKNOWN),
        ("azure", {AZURE: "sometimes"}, UNKNOWN),
        ("aws", {AWS + "scheme": "sometimes", AZURE: "true"}, UNKNOWN),
        # A value of another provider that declares nothing is not read.
        ("aws", {AZURE: "sometimes"}, PUBLIC),
        # The AWS controller annotation means nothing to another provider.
        ("aws", {AWS + "type": "external"}, UNKNOWN),
        ("aws", {AWS + "type": "nlb-ip"}, UNKNOWN),
        ("azure", {AWS + "type": "external"}, PUBLIC),
        ("gke", {AWS + "type": "external"}, PUBLIC),
    ],
)
def test_named_provider_reads_only_its_own_annotations(
    tmp_path, provider, annotations, expected
):
    graph = _graph(tmp_path, "type: LoadBalancer", annotations, provider)
    assert _exposures(graph) == expected
    assert _gap_codes(graph) == (
        ["k8s.service_exposure_unknown"] if expected == UNKNOWN else []
    )


@pytest.mark.parametrize("provider", PROVIDERS)
def test_load_balancer_class_is_unknown_for_every_provider(tmp_path, provider):
    graph = _graph(
        tmp_path,
        "type: LoadBalancer\nloadBalancerClass: example.test/lb",
        None,
        provider,
    )
    assert _exposures(graph) == UNKNOWN
    assert _gap_codes(graph) == ["k8s.service_exposure_unknown"]


@pytest.mark.parametrize("provider", PROVIDERS)
@pytest.mark.parametrize(
    "spec,expected",
    [
        ("type: ClusterIP", []),
        ("type: NodePort", UNKNOWN),
        ("externalIPs: [198.51.100.7]", UNKNOWN),
    ],
)
def test_provider_does_not_change_other_service_types(
    tmp_path, provider, spec, expected
):
    graph = _graph(
        tmp_path, spec, {AZURE: "true", AWS + "scheme": "internal"}, provider
    )
    assert _exposures(graph) == expected


@pytest.mark.parametrize("provider", ["", "AWS", "eks", "aws ", "gcp", "openstack"])
def test_unknown_provider_is_rejected(tmp_path, provider):
    with pytest.raises(ValueError, match="Unknown Kubernetes provider"):
        _graph(tmp_path, "type: LoadBalancer", None, provider)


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


def test_service_that_becomes_an_internal_load_balancer_is_a_visible_change(tmp_path):
    _gate(
        tmp_path,
        ("type: ClusterIP", None),
        ("type: LoadBalancer", {AWS + "scheme": "internal"}),
    )

    diff = json.loads((tmp_path / "diff" / "diff.json").read_text(encoding="utf-8"))
    assert [node["id"] for node in diff["added_nodes"]] == ["endpoint:private"]
    (edge,) = diff["added_edges"]
    assert (edge["from_node"], edge["to_node"]) == ("endpoint:private", TARGET)
    assert edge["exposure"] == {
        "state": "private",
        "basis": "Service type LoadBalancer with an internal scheme",
    }
    assert diff["removed_nodes"] == diff["removed_edges"] == []
    findings = {finding["id"]: finding for finding in diff["risk"]["findings"]}
    node = findings["endpoint:private"]
    assert (node["score"], node["severity"]) == (3, "medium")
    assert "public_endpoint" not in node["signals"]
    edge_finding = findings[f"endpoint:private->{TARGET}:calls"]
    assert (edge_finding["score"], edge_finding["severity"]) == (2, "low")
    assert "exposure=private" in edge_finding["signals"]
    assert "public_source" not in edge_finding["signals"]


# The provider option of the commands.

REPRODUCTION = ("type: LoadBalancer", {AZURE: "true"})


def _scan_command(tmp_path, *options, service=REPRODUCTION):
    source = tmp_path / "src"
    source.mkdir()
    (source / "svc.yaml").write_text(_manifest(*service), encoding="utf-8")
    out = tmp_path / "out"
    result = CliRunner().invoke(
        app, ["scan", "--path", str(source), "--out", str(out), *options]
    )
    snapshot = out / "boundaries.json"
    return result, (
        json.loads(snapshot.read_text(encoding="utf-8")) if snapshot.exists() else None
    )


def _edge_states(snapshot):
    return [
        (edge["from_node"], edge["exposure"]["state"]) for edge in snapshot["edges"]
    ]


def test_scan_without_a_provider_accepts_the_annotation_of_any_provider(tmp_path):
    result, snapshot = _scan_command(tmp_path, "--require-complete")

    assert result.exit_code == 0, result.output
    assert _edge_states(snapshot) == [("endpoint:private", "private")]
    assert snapshot["coverage"]["gaps"] == []


def test_scan_with_a_provider_reports_the_annotation_of_another_one(tmp_path):
    result, snapshot = _scan_command(
        tmp_path, "--kubernetes-provider", "aws", "--require-complete"
    )

    assert result.exit_code == 1, result.output
    assert _edge_states(snapshot) == [("endpoint:public", "unknown")]
    assert [gap["code"] for gap in snapshot["coverage"]["gaps"]] == [
        "k8s.service_exposure_unknown"
    ]


def test_scan_with_the_provider_of_the_annotation_is_complete(tmp_path):
    result, snapshot = _scan_command(
        tmp_path, "--kubernetes-provider", "azure", "--require-complete"
    )

    assert result.exit_code == 0, result.output
    assert _edge_states(snapshot) == [("endpoint:private", "private")]


def test_scan_rejects_a_provider_it_does_not_know(tmp_path):
    result, snapshot = _scan_command(tmp_path, "--kubernetes-provider", "openstack")

    assert result.exit_code == 2, result.output
    assert snapshot is None


def test_scan_of_rendered_manifests_takes_the_provider(tmp_path):
    rendered = tmp_path / "rendered.yaml"
    rendered.write_text(_manifest(*REPRODUCTION), encoding="utf-8")
    out = tmp_path / "out"

    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--rendered-kubernetes",
            str(rendered),
            "--rendered-by",
            "helm",
            "--kubernetes-provider",
            "gke",
            "--out",
            str(out),
        ],
    )

    assert result.exit_code == 0, result.output
    snapshot = json.loads((out / "boundaries.json").read_text(encoding="utf-8"))
    assert _edge_states(snapshot) == [("endpoint:public", "unknown")]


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


def _pr_diff(tmp_path, *options, base=("type: ClusterIP",), head=REPRODUCTION):
    """Diff a commit that turns a ClusterIP Service into the reproduction."""
    if not shutil.which("git"):
        pytest.skip("git executable not found")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "svc.yaml").write_text(_manifest(*base), encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "base")
    (repo / "svc.yaml").write_text(_manifest(*head), encoding="utf-8")
    _git(repo, "commit", "-q", "-am", "head")
    out = tmp_path / "out"
    result = CliRunner().invoke(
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
    assert result.exit_code == 0, result.output
    return json.loads((out / "diff.json").read_text(encoding="utf-8"))


def test_pr_diff_without_a_provider_shows_the_internal_load_balancer(tmp_path):
    diff = _pr_diff(tmp_path)

    assert [
        (edge["from_node"], edge["exposure"]["state"]) for edge in diff["added_edges"]
    ] == [("endpoint:private", "private")]
    assert diff["coverage"]["head"]["gaps"] == []


def test_pr_diff_with_a_provider_reports_the_annotation_of_another_one(tmp_path):
    diff = _pr_diff(tmp_path, "--kubernetes-provider", "aws")

    assert [
        (edge["from_node"], edge["exposure"]["state"]) for edge in diff["added_edges"]
    ] == [("endpoint:public", "unknown")]
    assert [gap["code"] for gap in diff["coverage"]["head"]["gaps"]] == [
        "k8s.service_exposure_unknown"
    ]
    assert diff["coverage"]["base"]["gaps"] == []


def test_pr_diff_applies_the_provider_to_the_base_as_well(tmp_path):
    diff = _pr_diff(
        tmp_path,
        "--kubernetes-provider",
        "aws",
        base=REPRODUCTION,
        head=("type: ClusterIP",),
    )

    assert [
        (edge["from_node"], edge["exposure"]["state"]) for edge in diff["removed_edges"]
    ] == [("endpoint:public", "unknown")]
    assert [gap["code"] for gap in diff["coverage"]["base"]["gaps"]] == [
        "k8s.service_exposure_unknown"
    ]
    assert diff["coverage"]["head"]["gaps"] == []
