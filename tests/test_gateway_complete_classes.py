"""A scan can be told that it holds every Gateway of a class.

Envoy Gateway gives merged Gateways one Service, with the annotations and
the addresses of whichever Gateway of the class it handles last. Behind a
load balancer the exposure of that Service is established only when the scan
holds every Gateway of the class and each of them gives the same one.
"""

import json
import subprocess
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.parsers.gateway_api import named_gateway_classes
from boundarydiff.parsers.k8s import parse_k8s_manifests

API = "gateway.networking.k8s.io/v1"
ENVOY = "gateway.envoyproxy.io/gatewayclass-controller"
NGINX = "gateway.nginx.org/nginx-gateway-controller"
AWS_SCHEME = "service.beta.kubernetes.io/aws-load-balancer-scheme"
INTERNAL = {AWS_SCHEME: "internal"}
FACING = {AWS_SCHEME: "internet-facing"}
PRIVATE = ("private", "Envoy Gateway Gateway Service with an internal scheme")
PUBLIC = ("public", "Envoy Gateway Gateway Service without an internal scheme")
CLUSTER_IP = ("private", "Envoy Gateway Gateway Service type ClusterIP")
UNKNOWN = ("unknown", "Gateway class or address scope not established")
ADDRESS = [{"type": "IPAddress", "value": "203.0.113.7"}]
UNSET = object()


def _service():
    return {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "web", "namespace": "shop"},
        "spec": {"selector": {"app": "web"}, "ports": [{"port": 80}]},
    }


def _route():
    return {
        "apiVersion": API,
        "kind": "HTTPRoute",
        "metadata": {"name": "web", "namespace": "shop"},
        "spec": {
            "parentRefs": [{"name": "edge"}],
            "hostnames": ["shop.example.com"],
            "rules": [{"backendRefs": [{"name": "web", "port": 80}]}],
        },
    }


def _class(name="mesh", controller=ENVOY, proxy="proxy"):
    return {
        "apiVersion": API,
        "kind": "GatewayClass",
        "metadata": {"name": name},
        "spec": {
            "controllerName": controller,
            "parametersRef": {
                "group": "gateway.envoyproxy.io",
                "kind": "EnvoyProxy",
                "name": proxy,
                "namespace": "infra",
            },
        },
    }


def _proxy(service=UNSET, merge=True, name="proxy"):
    spec = {}
    if merge is not UNSET:
        spec["mergeGateways"] = merge
    if service is not UNSET:
        spec["provider"] = {
            "type": "Kubernetes",
            "kubernetes": {"envoyService": service},
        }
    return {
        "apiVersion": "gateway.envoyproxy.io/v1alpha1",
        "kind": "EnvoyProxy",
        "metadata": {"name": name, "namespace": "infra"},
        "spec": spec,
    }


def _gateway(
    scheme=UNSET,
    name="edge",
    namespace="shop",
    class_name="mesh",
    addresses=UNSET,
    own=UNSET,
):
    """A Gateway. The route of every scan here is served by edge in shop."""
    spec = {
        "gatewayClassName": class_name,
        "listeners": [{"name": "http", "port": 80, "protocol": "HTTP"}],
    }
    if scheme is not UNSET:
        spec["infrastructure"] = {"annotations": scheme}
    if addresses is not UNSET:
        spec["addresses"] = addresses
    metadata = {"name": name, "namespace": namespace}
    if own is not UNSET:
        metadata["annotations"] = own
    return {"apiVersion": API, "kind": "Gateway", "metadata": metadata, "spec": spec}


def _other(scheme=UNSET, **settings):
    """Another Gateway, which serves no route of the scan."""
    return _gateway(scheme, **{"name": "other", "namespace": "pay", **settings})


def _write(directory, *docs, name="app.yaml"):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(yaml.safe_dump_all(list(docs)), encoding="utf-8")
    return directory


def _scan(tmp_path, *docs, complete=("mesh",), provider="aws"):
    _write(tmp_path, _service(), _route(), _class(), *docs)
    return parse_k8s_manifests(
        str(tmp_path), provider=provider, complete_gateway_classes=complete
    )


def _exposure(graph):
    (edge,) = graph.edges
    return edge.exposure.state.value, edge.exposure.basis


def _established(graph, expected):
    assert _exposure(graph) == expected
    assert graph.coverage.gaps == ()
    return True


def _not_established(graph):
    assert _exposure(graph) == UNKNOWN
    assert [(gap.code, gap.resource) for gap in graph.coverage.gaps] == [
        ("k8s.gateway_exposure_unknown", "edge")
    ]
    return True


# The EnvoyProxy of the class decides the scheme


def test_reproduction_is_private_once_the_class_is_complete(tmp_path):
    docs = [_proxy({"annotations": INTERNAL}), _gateway()]

    assert _established(_scan(tmp_path / "told", *docs), PRIVATE)
    assert _not_established(_scan(tmp_path / "untold", *docs, complete=()))


@pytest.mark.parametrize(
    "service",
    [
        {"annotations": INTERNAL},
        {"type": "LoadBalancer", "annotations": INTERNAL},
        {"patch": {"value": {"metadata": {"annotations": INTERNAL}}}},
        {
            "annotations": FACING,
            "patch": {
                "type": "JSONMerge",
                "value": {"metadata": {"annotations": INTERNAL}},
            },
        },
    ],
)
@pytest.mark.parametrize("scheme", [UNSET, {}, FACING, INTERNAL, {"team": "shop"}])
@pytest.mark.parametrize("other", [UNSET, {}, FACING, INTERNAL, {"team": "pay"}])
def test_scheme_of_the_envoy_proxy_outweighs_that_of_any_gateway(
    tmp_path, service, scheme, other
):
    graph = _scan(tmp_path, _proxy(service), _gateway(scheme), _other(other))

    assert _established(graph, PRIVATE)


@pytest.mark.parametrize("service", [UNSET, {}, {"annotations": FACING}])
def test_complete_class_without_an_internal_scheme_is_public(tmp_path, service):
    graph = _scan(tmp_path, _proxy(service), _gateway(), _other())

    assert _established(graph, PUBLIC)


# The Gateways of the class decide the scheme


@pytest.mark.parametrize(
    "scheme, other, expected",
    [
        (INTERNAL, INTERNAL, PRIVATE),
        (INTERNAL, {**INTERNAL, "team": "pay"}, PRIVATE),
        (UNSET, UNSET, PUBLIC),
        (FACING, UNSET, PUBLIC),
        (UNSET, FACING, PUBLIC),
        ({"team": "shop"}, {}, PUBLIC),
    ],
)
def test_gateways_of_the_class_that_agree(tmp_path, scheme, other, expected):
    graph = _scan(tmp_path, _proxy({}), _gateway(scheme), _other(other))

    assert _established(graph, expected)


@pytest.mark.parametrize(
    "scheme, other",
    [
        # The Service is internal or not by the Gateway that is handled last.
        (INTERNAL, UNSET),
        (UNSET, INTERNAL),
        (INTERNAL, FACING),
        (FACING, INTERNAL),
        (INTERNAL, {}),
        (INTERNAL, {"team": "pay"}),
        # One Gateway gives a scheme that the provider does not know.
        (INTERNAL, {AWS_SCHEME: "other"}),
        ({AWS_SCHEME: "other"}, INTERNAL),
        (UNSET, {AWS_SCHEME: "other"}),
    ],
)
def test_gateways_of_the_class_that_differ_establish_nothing(tmp_path, scheme, other):
    graph = _scan(tmp_path, _proxy({}), _gateway(scheme), _other(other))

    assert _not_established(graph)


def test_every_gateway_of_the_class_is_read(tmp_path):
    """Also one in another namespace and one that serves no route."""
    gateways = [
        _gateway(INTERNAL),
        _other(INTERNAL),
        _gateway(INTERNAL, name="third", namespace="shop"),
    ]

    assert _established(_scan(tmp_path / "same", _proxy({}), *gateways), PRIVATE)
    gateways[2] = _gateway(UNSET, name="third", namespace="shop")
    assert _not_established(_scan(tmp_path / "differs", _proxy({}), *gateways))


def test_gateway_of_another_class_does_not_decide(tmp_path):
    graph = _scan(
        tmp_path,
        _proxy({}),
        _gateway(INTERNAL),
        _other(FACING, class_name="other", addresses=ADDRESS),
    )

    assert _established(graph, PRIVATE)


def test_gateways_of_another_complete_class_do_not_decide(tmp_path):
    """Each class has a Service of its own."""
    graph = _scan(
        tmp_path,
        _proxy({}),
        _gateway(INTERNAL),
        _other(FACING, class_name="other", addresses=ADDRESS),
        complete=("mesh", "other"),
    )

    assert _established(graph, PRIVATE)


def test_listener_set_is_no_gateway_of_the_class(tmp_path):
    """A ListenerSet gives the Service of its Gateway nothing, whatever
    fields of a Gateway its manifest has."""
    listener_set = {
        "apiVersion": API,
        "kind": "ListenerSet",
        "metadata": {"name": "extra", "namespace": "shop"},
        "spec": {
            "parentRef": {"name": "edge"},
            "listeners": [{"name": "app", "port": 81, "protocol": "HTTP"}],
            "gatewayClassName": "mesh",
            "addresses": ADDRESS,
        },
    }

    graph = _scan(tmp_path, _proxy({}), _gateway(INTERNAL), listener_set)

    assert _established(graph, PRIVATE)


@pytest.mark.parametrize("class_name", [None, 5, True, ["mesh"], {"name": "mesh"}])
def test_gateway_whose_class_is_no_name_is_of_no_class(tmp_path, class_name):
    """The API server takes no such Gateway."""
    graph = _scan(
        tmp_path, _proxy({}), _gateway(INTERNAL), _other(FACING, class_name=class_name)
    )

    assert _established(graph, PRIVATE)


def test_gateway_that_two_manifests_declare_is_read_from_both(tmp_path):
    """Which of the two is applied last is not known. The scan reports the
    second declaration as a gap of its own either way."""
    _write(tmp_path / "differs", _other(UNSET), name="first.yaml")
    _write(tmp_path / "differs", _other(INTERNAL), name="second.yaml")
    _write(tmp_path / "same", _other(INTERNAL), name="first.yaml")
    _write(tmp_path / "same", _other(INTERNAL), name="second.yaml")
    docs = [_proxy({}), _gateway(INTERNAL)]

    differs = _scan(tmp_path / "differs", *docs)
    same = _scan(tmp_path / "same", *docs)

    assert _exposure(differs) == UNKNOWN
    assert _exposure(same) == PRIVATE
    assert sorted(gap.code for gap in differs.coverage.gaps) == [
        "k8s.gateway_exposure_unknown",
        "k8s.node_id_collision",
        "k8s.node_id_collision",
    ]
    assert [gap.code for gap in same.coverage.gaps] == ["k8s.node_id_collision"] * 2


# Addresses


@pytest.mark.parametrize(
    "addresses",
    [
        ADDRESS,
        [{"type": "Hostname", "value": "edge.example.com"}],
        [{"value": "10.0.0.7"}],
        [{}],
    ],
)
@pytest.mark.parametrize("service", [{"annotations": INTERNAL}, {}])
def test_address_on_any_gateway_of_the_class_establishes_nothing(
    tmp_path, addresses, service
):
    """An address of a Gateway of the class becomes an external IP of the
    one Service."""
    on_other = _scan(
        tmp_path / "other",
        _proxy(service),
        _gateway(INTERNAL),
        _other(INTERNAL, addresses=addresses),
    )
    on_own = _scan(
        tmp_path / "own",
        _proxy(service),
        _gateway(INTERNAL, addresses=addresses),
        _other(INTERNAL),
    )

    assert _not_established(on_other)
    assert _not_established(on_own)


@pytest.mark.parametrize("addresses", [None, []])
def test_empty_list_of_addresses_is_none(tmp_path, addresses):
    graph = _scan(
        tmp_path, _proxy({}), _gateway(INTERNAL), _other(INTERNAL, addresses=addresses)
    )

    assert _established(graph, PRIVATE)


# The annotations of the Gateway itself


def test_scheme_on_another_gateway_itself_establishes_nothing(tmp_path):
    """Whether the controller copies the annotations of a Gateway itself to
    the Service depends on its version, for each Gateway of the class."""
    told = _scan(tmp_path / "a", _proxy({}), _gateway(), _other(own=INTERNAL))
    plain = _scan(tmp_path / "b", _proxy({}), _gateway(), _other(own={"team": "pay"}))

    assert _not_established(told)
    assert _established(plain, PUBLIC)


def test_each_gateway_is_judged_with_its_own_infrastructure(tmp_path):
    """A Gateway with a scheme on itself and no annotations for its
    infrastructure can change the load balancer, whatever the Gateway of
    the route has for its own."""
    docs = [_proxy({"annotations": INTERNAL}), _gateway({"team": "shop"})]

    told = _scan(tmp_path / "a", *docs, _other(own=FACING))
    plain = _scan(tmp_path / "b", *docs, _other(own={"team": "pay"}))

    assert _not_established(told)
    assert _established(plain, PRIVATE)


# What the statement does not change


@pytest.mark.parametrize("complete", [(), ("other",), ("mesh2",), ("mesh.example",)])
def test_class_that_is_not_named_stays_not_established(tmp_path, complete):
    graph = _scan(
        tmp_path, _proxy({"annotations": INTERNAL}), _gateway(), complete=complete
    )

    assert _not_established(graph)


def test_several_classes_can_be_named(tmp_path):
    graph = _scan(
        tmp_path,
        _proxy({"annotations": INTERNAL}),
        _gateway(),
        complete=("other", "mesh"),
    )

    assert _established(graph, PRIVATE)


def test_complete_class_without_a_provider_establishes_nothing(tmp_path):
    graph = _scan(
        tmp_path, _proxy({"annotations": INTERNAL}), _gateway(), provider=None
    )

    assert _not_established(graph)


@pytest.mark.parametrize(
    "service",
    [
        {"type": "NodePort", "annotations": INTERNAL},
        {
            "annotations": INTERNAL,
            "patch": {"value": {"spec": {"externalIPs": ["203.0.113.7"]}}},
        },
        {"annotations": INTERNAL, "patch": {"type": "JSONPatch", "value": []}},
        {"annotations": {AWS_SCHEME: "other"}},
    ],
)
def test_service_that_is_not_evaluated_stays_so(tmp_path, service):
    assert _not_established(_scan(tmp_path, _proxy(service), _gateway(), _other()))


def test_provider_that_is_not_kubernetes_stays_not_established(tmp_path):
    proxy = _proxy()
    proxy["spec"]["provider"] = {"type": "Host"}

    assert _not_established(_scan(tmp_path, proxy, _gateway(INTERNAL)))


@pytest.mark.parametrize("complete", [(), ("mesh",)])
@pytest.mark.parametrize("other", [UNSET, FACING])
def test_cluster_ip_service_is_private_with_or_without_the_statement(
    tmp_path, complete, other
):
    graph = _scan(
        tmp_path,
        _proxy({"type": "ClusterIP"}),
        _gateway(),
        _other(other, addresses=ADDRESS),
        complete=complete,
    )

    assert _established(graph, CLUSTER_IP)


@pytest.mark.parametrize("merge", [UNSET, False])
def test_gateways_that_are_not_merged_have_a_service_each(tmp_path, merge):
    """The other Gateways of the class then decide nothing."""
    graph = _scan(
        tmp_path,
        _proxy({}, merge=merge),
        _gateway(INTERNAL),
        _other(FACING, addresses=ADDRESS),
    )

    assert _established(graph, PRIVATE)


@pytest.mark.parametrize("merge", ["true", 1, {}])
def test_merge_setting_that_is_no_boolean_stays_not_established(tmp_path, merge):
    graph = _scan(tmp_path, _proxy({"annotations": INTERNAL}, merge=merge), _gateway())

    assert _not_established(graph)


def test_class_of_another_controller_is_read_as_before(tmp_path):
    """NGINX Gateway Fabric gives each Gateway a Service of its own."""
    nginx_class = _class(controller=NGINX)
    nginx_class["spec"]["parametersRef"] = {
        "group": "gateway.nginx.org",
        "kind": "NginxProxy",
        "name": "proxy",
        "namespace": "infra",
    }
    proxy = {
        "apiVersion": "gateway.nginx.org/v1alpha2",
        "kind": "NginxProxy",
        "metadata": {"name": "proxy", "namespace": "infra"},
        "spec": {"kubernetes": {}},
    }
    _write(tmp_path, _service(), _route(), nginx_class, proxy)
    _write(tmp_path, _gateway(INTERNAL), _other(FACING), name="gateways.yaml")

    for complete in ((), ("mesh",)):
        graph = parse_k8s_manifests(
            str(tmp_path), provider="aws", complete_gateway_classes=complete
        )
        assert _exposure(graph) == (
            "private",
            "NGINX Gateway Fabric Gateway Service with an internal scheme",
        )


# Malformed Gateways of a scan that names a class


MALFORMED = [
    {"spec": None},
    {"spec": []},
    {"spec": "mesh"},
    {"spec": {"gatewayClassName": "mesh", "infrastructure": []}},
    {"spec": {"gatewayClassName": "mesh", "infrastructure": "x"}},
    {"spec": {"gatewayClassName": "mesh", "infrastructure": {"annotations": []}}},
    {"spec": {"gatewayClassName": "mesh", "infrastructure": {"annotations": "x"}}},
    {"spec": {"gatewayClassName": "mesh", "addresses": {}}},
    {"spec": {"gatewayClassName": "mesh", "addresses": "203.0.113.7"}},
    {"spec": {"gatewayClassName": "mesh"}, "annotations": []},
    {"spec": {"gatewayClassName": "mesh"}, "annotations": "x"},
]


@pytest.mark.parametrize("malformed", MALFORMED)
def test_malformed_gateway_fails_a_scan_that_names_a_class(tmp_path, malformed):
    """What it gives the one Service cannot be read, and it serves no route,
    so nothing else would report it."""
    broken = _other()
    if malformed["spec"] is None:
        del broken["spec"]
    else:
        broken["spec"] = malformed["spec"]
    if "annotations" in malformed:
        broken["metadata"]["annotations"] = malformed["annotations"]
    _write(tmp_path, broken, name="broken.yaml")
    docs = [_proxy({"annotations": INTERNAL}), _gateway()]

    if malformed["spec"] is None:
        # A Gateway without a spec is of no class.
        assert _established(_scan(tmp_path, *docs), PRIVATE)
        return
    with pytest.raises(ValueError) as error:
        _scan(tmp_path, *docs)
    assert "broken.yaml" in str(error.value)


@pytest.mark.parametrize(
    "spec",
    [
        {"gatewayClassName": "other", "infrastructure": []},
        {"gatewayClassName": "other", "addresses": "203.0.113.7"},
        {"gatewayClassName": 5, "infrastructure": "x"},
    ],
)
def test_malformed_gateway_of_another_class_is_not_read(tmp_path, spec):
    broken = _other()
    broken["spec"] = spec
    graph = _scan(tmp_path, _proxy({"annotations": INTERNAL}), _gateway(), broken)

    assert _established(graph, PRIVATE)


# A spec that is no mapping fails every scan.
@pytest.mark.parametrize(
    "malformed", [case for case in MALFORMED if isinstance(case["spec"], dict | None)]
)
def test_malformed_gateway_is_not_read_when_no_class_is_named(tmp_path, malformed):
    """A scan that names no class reads a Gateway as it did before."""
    broken = _other()
    if malformed["spec"] is None:
        del broken["spec"]
    else:
        broken["spec"] = malformed["spec"]
    if "annotations" in malformed:
        broken["metadata"]["annotations"] = malformed["annotations"]
    graph = _scan(
        tmp_path, _proxy({"type": "ClusterIP"}), _gateway(), broken, complete=()
    )

    assert _established(graph, CLUSTER_IP)


# The names a scan is given


@pytest.mark.parametrize(
    "names, expected",
    [
        ((), frozenset()),
        (["mesh"], frozenset({"mesh"})),
        (["mesh", "mesh", "edge-1"], frozenset({"mesh", "edge-1"})),
        (["a"], frozenset({"a"})),
        (["0"], frozenset({"0"})),
        (["envoy.example.com"], frozenset({"envoy.example.com"})),
        (["a" * 253], frozenset({"a" * 253})),
    ],
)
def test_names_of_classes_are_kept(names, expected):
    assert named_gateway_classes(names) == expected


@pytest.mark.parametrize(
    "name",
    [
        "",
        " ",
        "Mesh",
        "mesh_1",
        "-mesh",
        "mesh-",
        ".mesh",
        "mesh.",
        "mesh..edge",
        "mesh.-edge",
        "mesh edge",
        "mesh,edge",
        "mesh\n",
        "*",
        "a" * 254,
        None,
        5,
        ["mesh"],
    ],
)
def test_name_that_no_class_can_have_is_rejected(name):
    """It would match nothing, and the scan would look as if it had been
    told of a class."""
    with pytest.raises(ValueError, match="Invalid Gateway class name"):
        named_gateway_classes([name])


def test_scan_rejects_a_name_that_no_class_can_have(tmp_path):
    with pytest.raises(ValueError, match="Invalid Gateway class name 'Mesh_1'"):
        _scan(tmp_path, _proxy({}), _gateway(), complete=("Mesh_1",))


# The command line


DOCS = [_service(), _route(), _class(), _proxy({"annotations": INTERNAL}), _gateway()]


def _scan_command(tmp_path, *options, docs=DOCS):
    source = _write(tmp_path / "source", *docs)
    out = tmp_path / "out"
    result = CliRunner().invoke(
        app,
        ["scan", "--path", str(source), "--out", str(out), "--require-complete"]
        + list(options),
    )
    snapshot = out / "boundaries.json"
    if not snapshot.exists():
        return result.exit_code, result.output, None
    loaded = json.loads(snapshot.read_text(encoding="utf-8"))
    return (
        result.exit_code,
        loaded["coverage"]["status"],
        [edge["exposure"]["state"] for edge in loaded["edges"]],
    )


def test_scan_takes_the_class_from_the_command_line(tmp_path):
    told = _scan_command(
        tmp_path / "a",
        "--kubernetes-provider",
        "aws",
        "--complete-gateway-class",
        "mesh",
    )
    untold = _scan_command(tmp_path / "b", "--kubernetes-provider", "aws")
    other = _scan_command(
        tmp_path / "c",
        "--kubernetes-provider",
        "aws",
        "--complete-gateway-class",
        "other",
    )

    assert told == (0, "complete", ["private"])
    assert untold == (1, "incomplete", ["unknown"])
    assert other == (1, "incomplete", ["unknown"])


def test_scan_takes_several_classes(tmp_path):
    result = _scan_command(
        tmp_path,
        "--kubernetes-provider",
        "aws",
        "--complete-gateway-class",
        "other",
        "--complete-gateway-class",
        "mesh",
    )

    assert result == (0, "complete", ["private"])


def test_scan_rejects_a_class_name_from_the_command_line(tmp_path):
    code, output, snapshot = _scan_command(
        tmp_path, "--complete-gateway-class", "Mesh_1"
    )

    assert code == 1
    assert "Invalid Gateway class name 'Mesh_1'" in output
    assert snapshot is None


def test_scan_of_a_plan_alone_rejects_a_class_name(tmp_path):
    """The name is checked where it is given, also when no manifest of
    Kubernetes is read."""
    plan = Path(__file__).resolve().parent / "resolved_cases"
    out = tmp_path / "out"
    arguments = [
        "scan",
        "--terraform-plan",
        str(plan / "source-equivalent.plan.json"),
        "--out",
        str(out),
        "--complete-gateway-class",
    ]

    rejected = CliRunner().invoke(app, [*arguments, "Mesh_1"])
    assert rejected.exit_code == 1
    assert "Invalid Gateway class name 'Mesh_1'" in rejected.output
    assert not out.exists()
    taken = CliRunner().invoke(app, [*arguments, "mesh"])
    assert taken.exit_code == 0, taken.output


def test_scan_of_rendered_manifests_takes_the_class(tmp_path):
    rendered = tmp_path / "rendered.yaml"
    rendered.write_text(yaml.safe_dump_all(DOCS), encoding="utf-8")

    def scan(name, *options):
        out = tmp_path / name
        result = CliRunner().invoke(
            app,
            [
                "scan",
                "--rendered-kubernetes",
                str(rendered),
                "--rendered-by",
                "helm",
                "--kubernetes-provider",
                "aws",
                "--out",
                str(out),
                *options,
            ],
        )
        assert result.exit_code == 0, result.output
        loaded = json.loads((out / "boundaries.json").read_text(encoding="utf-8"))
        return [edge["exposure"]["state"] for edge in loaded["edges"]]

    assert scan("told", "--complete-gateway-class", "mesh") == ["private"]
    assert scan("untold") == ["unknown"]


def _git(repo, *arguments):
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            *arguments,
        ],
        check=True,
        capture_output=True,
    )


def _pr_diff(tmp_path, *options, joins=None):
    """The head adds a Gateway of the class, one that leaves the scheme out
    unless another is given."""
    repo = tmp_path / "repo"
    base = [_service(), _route(), _class(), _proxy({}), _gateway(INTERNAL)]
    _write(repo, *base)
    _git(repo, "init", "-q")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "base")
    _write(repo, *base, _other() if joins is None else joins)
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
            "--kubernetes-provider",
            "aws",
            *options,
        ],
    )
    assert result.exit_code == 0, result.output
    return json.loads((out / "diff.json").read_text(encoding="utf-8"))


def _states(edges):
    return [edge["exposure"]["state"] for edge in edges]


def test_pr_diff_applies_the_class_to_both_sides(tmp_path):
    """A Gateway that joins the class can make the one Service public, and
    the diff shows it."""
    diff = _pr_diff(tmp_path, "--complete-gateway-class", "mesh")

    assert _states(diff["removed_edges"]) == ["private"]
    assert _states(diff["added_edges"]) == ["unknown"]
    assert diff["coverage"]["base"]["gaps"] == []
    assert [gap["code"] for gap in diff["coverage"]["head"]["gaps"]] == [
        "k8s.gateway_exposure_unknown"
    ]


def test_pr_diff_knows_a_head_whose_gateways_agree(tmp_path):
    diff = _pr_diff(
        tmp_path, "--complete-gateway-class", "mesh", joins=_other(INTERNAL)
    )

    assert diff["added_edges"] == []
    assert diff["removed_edges"] == []
    for side in ("base", "head"):
        assert diff["coverage"][side]["gaps"] == []


def test_pr_diff_rejects_a_class_name(tmp_path):
    repo = tmp_path / "repo"
    _write(repo, _service())
    _git(repo, "init", "-q")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "base")
    out = tmp_path / "out"

    result = CliRunner().invoke(
        app,
        [
            "pr-diff",
            "--repo",
            str(repo),
            "--base-ref",
            "HEAD",
            "--head-ref",
            "HEAD",
            "--out",
            str(out),
            "--complete-gateway-class",
            "Mesh_1",
        ],
    )

    assert result.exit_code == 1
    assert "Invalid Gateway class name 'Mesh_1'" in result.output
    assert not (out / "diff.json").exists()


def test_pr_diff_without_the_class_knows_neither_side(tmp_path):
    diff = _pr_diff(tmp_path)

    assert diff["added_edges"] == []
    assert diff["removed_edges"] == []
    for side in ("base", "head"):
        assert [gap["code"] for gap in diff["coverage"][side]["gaps"]] == [
            "k8s.gateway_exposure_unknown"
        ]
