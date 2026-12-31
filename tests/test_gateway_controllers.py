"""Where a Gateway of a controller that runs in the cluster is reached from.

Istio, Envoy Gateway, and Cilium create a Service of type LoadBalancer for a
Gateway and copy spec.infrastructure.annotations onto it. A wrong private is
the dangerous error, so private needs the annotation of the provider on the
Gateway itself, the GatewayClass that names the controller, and nothing in
the scan that changes the Service.
"""

import json

import pytest
import yaml
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.parsers.k8s import parse_k8s_manifests

API = "gateway.networking.k8s.io/v1"
ISTIO = "istio.io/gateway-controller"
ENVOY = "gateway.envoyproxy.io/gatewayclass-controller"
CILIUM = "io.cilium/gateway-controller"
PRODUCTS = {ISTIO: "Istio", ENVOY: "Envoy Gateway", CILIUM: "Cilium"}
CONTROLLERS = list(PRODUCTS)
AWS_SCHEME = "service.beta.kubernetes.io/aws-load-balancer-scheme"
INTERNAL = {
    "aws": {AWS_SCHEME: "internal"},
    "azure": {"service.beta.kubernetes.io/azure-load-balancer-internal": "true"},
    "gke": {"networking.gke.io/load-balancer-type": "Internal"},
}
PROVIDERS = list(INTERNAL)
SERVICE_TYPE = "networking.istio.io/service-type"
CLASS_DEFAULTS = "gateway.istio.io/defaults-for-class"
EXPOSURE_GAP = ("k8s.gateway_exposure_unknown", "edge")
UNKNOWN = ("unknown", "Gateway class or address scope not established")
UNSET = object()


def _service():
    return {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "web", "namespace": "shop"},
        "spec": {"selector": {"app": "web"}, "ports": [{"port": 80}]},
    }


def _class(controller=ISTIO, name="mesh", parameters=UNSET):
    spec = {"controllerName": controller}
    if parameters is not UNSET:
        spec["parametersRef"] = parameters
    return {
        "apiVersion": API,
        "kind": "GatewayClass",
        "metadata": {"name": name},
        "spec": spec,
    }


def _gateway(
    scheme=UNSET,
    class_name="mesh",
    own=UNSET,
    parameters=UNSET,
    addresses=UNSET,
    infrastructure=UNSET,
):
    """scheme is spec.infrastructure.annotations, own is metadata.annotations."""
    spec = {
        "gatewayClassName": class_name,
        "listeners": [{"name": "http", "port": 80, "protocol": "HTTP"}],
    }
    if scheme is not UNSET:
        spec.setdefault("infrastructure", {})["annotations"] = scheme
    if parameters is not UNSET:
        spec.setdefault("infrastructure", {})["parametersRef"] = parameters
    if infrastructure is not UNSET:
        spec["infrastructure"] = infrastructure
    if addresses is not UNSET:
        spec["addresses"] = addresses
    metadata = {"name": "edge", "namespace": "shop"}
    if own is not UNSET:
        metadata["annotations"] = own
    return {"apiVersion": API, "kind": "Gateway", "metadata": metadata, "spec": spec}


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


def _config_map(class_name="mesh", api="v1", labels=UNSET):
    return {
        "apiVersion": api,
        "kind": "ConfigMap",
        "metadata": {
            "name": "defaults",
            "namespace": "istio-system",
            "labels": {CLASS_DEFAULTS: class_name} if labels is UNSET else labels,
        },
        "data": {"service": "spec:\n  type: NodePort\n"},
    }


def _scan(tmp_path, *docs, provider="aws"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "app.yaml").write_text(
        yaml.safe_dump_all([_service(), _route(), *docs]), encoding="utf-8"
    )
    return parse_k8s_manifests(str(tmp_path), provider=provider)


def _gaps(graph):
    return sorted((gap.code, gap.resource) for gap in graph.coverage.gaps)


def _exposure(graph):
    (edge,) = graph.edges
    return edge.exposure.state.value, edge.exposure.basis


def _established(graph, expected):
    assert _exposure(graph) == expected
    assert graph.coverage.gaps == ()
    assert graph.coverage.status == "complete"
    return True


def _not_established(graph):
    assert _exposure(graph) == UNKNOWN
    assert _gaps(graph) == [EXPOSURE_GAP]
    return True


def _private(controller):
    return (
        "private",
        f"{PRODUCTS[controller]} Gateway Service with an internal scheme",
    )


def _public(controller):
    return (
        "public",
        f"{PRODUCTS[controller]} Gateway Service without an internal scheme",
    )


# What establishes exposure


@pytest.mark.parametrize("provider", PROVIDERS)
@pytest.mark.parametrize("controller", CONTROLLERS)
def test_internal_annotation_of_the_provider_is_private(tmp_path, controller, provider):
    graph = _scan(
        tmp_path, _class(controller), _gateway(INTERNAL[provider]), provider=provider
    )

    assert _established(graph, _private(controller))


@pytest.mark.parametrize(
    "scheme",
    [UNSET, None, {}, {"team": "shop"}, {AWS_SCHEME: "internet-facing"}],
)
@pytest.mark.parametrize("controller", CONTROLLERS)
def test_load_balancer_without_an_internal_scheme_is_public(
    tmp_path, controller, scheme
):
    graph = _scan(tmp_path, _class(controller), _gateway(scheme))

    assert _established(graph, _public(controller))


@pytest.mark.parametrize("provider", ["azure", "gke"])
@pytest.mark.parametrize("controller", CONTROLLERS)
def test_load_balancer_of_each_provider_is_public_by_default(
    tmp_path, controller, provider
):
    graph = _scan(tmp_path, _class(controller), _gateway(), provider=provider)

    assert _established(graph, _public(controller))


def test_class_named_like_a_cloud_class_is_read_by_its_controller(tmp_path):
    """The name says internal. The controller that serves it creates a
    public load balancer."""
    graph = _scan(
        tmp_path,
        _class(ISTIO, "gke-l7-rilb"),
        _gateway(class_name="gke-l7-rilb"),
        provider="gke",
    )

    assert _established(graph, _public(ISTIO))


# The provider


@pytest.mark.parametrize("scheme", [INTERNAL["aws"], UNSET])
@pytest.mark.parametrize("controller", CONTROLLERS)
def test_load_balancer_needs_the_provider(tmp_path, controller, scheme):
    """Which annotation the cluster reads, and what it creates without one,
    depends on the provider."""
    graph = _scan(tmp_path, _class(controller), _gateway(scheme), provider=None)

    assert _not_established(graph)


@pytest.mark.parametrize(
    ("provider", "written_for"),
    [("gke", "aws"), ("azure", "aws"), ("aws", "gke"), ("aws", "azure")],
)
@pytest.mark.parametrize("controller", CONTROLLERS)
def test_internal_annotation_of_another_provider_establishes_nothing(
    tmp_path, controller, provider, written_for
):
    """The cluster ignores it and creates what its default calls for."""
    graph = _scan(
        tmp_path,
        _class(controller),
        _gateway(INTERNAL[written_for]),
        provider=provider,
    )

    assert _not_established(graph)


@pytest.mark.parametrize(
    "scheme",
    [
        {AWS_SCHEME: "private"},
        {AWS_SCHEME: ""},
        {AWS_SCHEME: ["internal"]},
        # Two annotations that contradict each other.
        {
            AWS_SCHEME: "internal",
            "service.beta.kubernetes.io/aws-load-balancer-internal": "false",
        },
        # The AWS Load Balancer Controller chooses its own default.
        {"service.beta.kubernetes.io/aws-load-balancer-type": "external"},
        {"service.beta.kubernetes.io/aws-load-balancer-type": "nlb-ip"},
    ],
)
def test_scheme_that_is_not_established_establishes_nothing(tmp_path, scheme):
    graph = _scan(tmp_path, _class(), _gateway(scheme))

    assert _not_established(graph)


# The controller


@pytest.mark.parametrize("class_name", ["istio", "cilium", "eg", "envoy-gateway"])
def test_class_that_is_not_in_the_scan_establishes_nothing(tmp_path, class_name):
    """A class name does not say which controller serves it."""
    graph = _scan(tmp_path, _class(), _gateway(INTERNAL["aws"], class_name=class_name))

    assert _not_established(graph)


@pytest.mark.parametrize(
    "controller",
    [
        "example.invalid/gateway-controller",
        # Other classes of Istio, which create no load balancer.
        "istio.io/mesh-controller",
        "istio.io/unmanaged-gateway",
        "istio.io/gateway-controller-2",
        "ISTIO.IO/GATEWAY-CONTROLLER",
        # NGINX Gateway Fabric, whose Service an NginxProxy configures.
        "gateway.nginx.org/nginx-gateway-controller",
        "",
        None,
        [ISTIO],
        {"name": ISTIO},
        7,
    ],
)
@pytest.mark.parametrize("scheme", [INTERNAL["aws"], UNSET])
def test_class_of_another_controller_establishes_nothing(tmp_path, controller, scheme):
    graph = _scan(tmp_path, _class(controller), _gateway(scheme))

    assert _not_established(graph)


@pytest.mark.parametrize("controller", CONTROLLERS)
def test_class_declared_twice_alike_decides(tmp_path, controller):
    graph = _scan(
        tmp_path, _class(controller), _class(controller), _gateway(INTERNAL["aws"])
    )

    assert _exposure(graph) == _private(controller)
    assert _gaps(graph) == [("k8s.node_id_collision", "GatewayClass mesh")]


@pytest.mark.parametrize(
    "other",
    [
        {"controller": "example.invalid/gateway-controller"},
        {"controller": ENVOY},
        {"parameters": {"group": "", "kind": "ConfigMap", "name": "options"}},
    ],
)
def test_class_declared_twice_differently_establishes_nothing(tmp_path, other):
    for order, classes in enumerate(
        ([_class(), _class(**other)], [_class(**other), _class()])
    ):
        graph = _scan(tmp_path / str(order), *classes, _gateway(INTERNAL["aws"]))

        assert _exposure(graph) == UNKNOWN
        assert _gaps(graph) == [
            EXPOSURE_GAP,
            ("k8s.node_id_collision", "GatewayClass mesh"),
        ]


# What changes the Service


PARAMETERS = [
    {"group": "", "kind": "ConfigMap", "name": "options"},
    {"group": "gateway.envoyproxy.io", "kind": "EnvoyProxy", "name": "options"},
    {
        "group": "cilium.io",
        "kind": "CiliumGatewayClassConfig",
        "name": "options",
        "namespace": "shop",
    },
    {},
]


@pytest.mark.parametrize("parameters", PARAMETERS)
@pytest.mark.parametrize("scheme", [INTERNAL["aws"], UNSET])
@pytest.mark.parametrize("controller", CONTROLLERS)
def test_parameters_of_the_class_that_are_absent_establish_nothing(
    tmp_path, controller, scheme, parameters
):
    """They configure the Service, and the scan holds none of them."""
    graph = _scan(tmp_path, _class(controller, parameters=parameters), _gateway(scheme))

    assert _not_established(graph)


@pytest.mark.parametrize("parameters", PARAMETERS)
@pytest.mark.parametrize("scheme", [INTERNAL["aws"], UNSET])
@pytest.mark.parametrize("controller", CONTROLLERS)
def test_parameters_of_the_gateway_that_are_absent_establish_nothing(
    tmp_path, controller, scheme, parameters
):
    graph = _scan(tmp_path, _class(controller), _gateway(scheme, parameters=parameters))

    assert _not_established(graph)


@pytest.mark.parametrize(
    "addresses",
    [
        [{"type": "IPAddress", "value": "203.0.113.7"}],
        [{"value": "10.0.0.7"}],
        [{"type": "Hostname", "value": "ingress.shop.svc.cluster.local"}],
    ],
)
@pytest.mark.parametrize("scheme", [INTERNAL["aws"], UNSET])
@pytest.mark.parametrize("controller", CONTROLLERS)
def test_gateway_with_an_address_establishes_nothing(
    tmp_path, controller, scheme, addresses
):
    """An address is a Service made by hand, an external IP, or a fixed one."""
    graph = _scan(tmp_path, _class(controller), _gateway(scheme, addresses=addresses))

    assert _not_established(graph)


@pytest.mark.parametrize("addresses", [[], None])
def test_gateway_without_an_address_decides(tmp_path, addresses):
    graph = _scan(tmp_path, _class(), _gateway(INTERNAL["aws"], addresses=addresses))

    assert _established(graph, _private(ISTIO))


# Annotations of the Gateway itself


@pytest.mark.parametrize(
    "own",
    [
        INTERNAL["aws"],
        INTERNAL["gke"],
        {AWS_SCHEME: "internet-facing"},
        # On the Service, this hands the load balancer to a controller
        # that chooses its own default.
        {"service.beta.kubernetes.io/aws-load-balancer-type": "external"},
    ],
)
@pytest.mark.parametrize("scheme", [UNSET, None, {}])
@pytest.mark.parametrize("controller", CONTROLLERS)
def test_scheme_on_the_gateway_itself_establishes_nothing(
    tmp_path, controller, scheme, own
):
    """Whether a controller copies them to the Service is a setting of its
    own, so they say neither internal nor public."""
    graph = _scan(tmp_path, _class(controller), _gateway(scheme, own=own))

    assert _not_established(graph)


@pytest.mark.parametrize("controller", CONTROLLERS)
def test_infrastructure_annotations_outweigh_those_of_the_gateway(tmp_path, controller):
    """Where the Gateway has them, no controller copies its own."""
    graph = _scan(
        tmp_path,
        _class(controller),
        _gateway(INTERNAL["aws"], own={AWS_SCHEME: "internet-facing"}),
    )

    assert _established(graph, _private(controller))


@pytest.mark.parametrize(
    "own",
    [
        {},
        None,
        {"team": "shop"},
        # Of another provider, and asking for what the cluster creates anyway.
        {"service.beta.kubernetes.io/azure-load-balancer-internal": "false"},
        {"networking.gke.io/load-balancer-type": "External"},
    ],
)
def test_other_annotations_of_the_gateway_change_nothing(tmp_path, own):
    graph = _scan(tmp_path, _class(), _gateway(own=own))

    assert _established(graph, _public(ISTIO))


# Istio: the type of the Service


def test_istio_load_balancer_type_is_the_default(tmp_path):
    for number, (scheme, expected) in enumerate(
        ((INTERNAL["aws"], _private(ISTIO)), (UNSET, _public(ISTIO)))
    ):
        graph = _scan(
            tmp_path / str(number),
            _class(),
            _gateway(scheme, own={SERVICE_TYPE: "LoadBalancer"}),
        )

        assert _established(graph, expected)


@pytest.mark.parametrize(
    "service_type",
    [
        "NodePort",
        "ExternalName",
        "loadbalancer",
        "clusterip",
        "",
        None,
        1,
        ["LoadBalancer"],
    ],
)
@pytest.mark.parametrize("scheme", [UNSET, INTERNAL["aws"]])
def test_istio_service_of_another_type_establishes_nothing(
    tmp_path, scheme, service_type
):
    """Reachability of a NodePort depends on node networking, and the other
    values are none that Istio defines."""
    graph = _scan(
        tmp_path, _class(), _gateway(scheme, own={SERVICE_TYPE: service_type})
    )

    assert _not_established(graph)


@pytest.mark.parametrize("controller", [ENVOY, CILIUM])
def test_istio_service_type_means_nothing_to_another_controller(tmp_path, controller):
    graph = _scan(
        tmp_path, _class(controller), _gateway(own={SERVICE_TYPE: "ClusterIP"})
    )

    assert _established(graph, _public(controller))


# Istio: defaults of a class


@pytest.mark.parametrize("api", ["v1", None])
@pytest.mark.parametrize("scheme", [UNSET, INTERNAL["aws"]])
def test_istio_class_defaults_of_a_node_port_establish_nothing(tmp_path, scheme, api):
    """The ConfigMap makes the Service a NodePort. One without an apiVersion
    is taken for the built-in kind."""
    graph = _scan(tmp_path, _class(), _gateway(scheme), _config_map(api=api))

    assert _not_established(graph)


@pytest.mark.parametrize(
    "config_map",
    [
        _config_map("other"),
        # A kind of another project of the same name.
        _config_map(api="example.invalid/v1"),
        _config_map(labels={"app": "mesh"}),
        _config_map(labels={}),
        _config_map(labels=None),
        _config_map(labels={CLASS_DEFAULTS: None}),
        _config_map(labels={CLASS_DEFAULTS: ["mesh"]}),
    ],
)
def test_other_config_maps_change_nothing(tmp_path, config_map):
    graph = _scan(tmp_path, _class(), _gateway(INTERNAL["aws"]), config_map)

    assert _established(graph, _private(ISTIO))


@pytest.mark.parametrize("controller", [ENVOY, CILIUM])
def test_istio_class_defaults_mean_nothing_to_another_controller(tmp_path, controller):
    graph = _scan(
        tmp_path, _class(controller), _gateway(INTERNAL["aws"]), _config_map()
    )

    assert _established(graph, _private(controller))


def test_config_map_without_readable_labels_does_not_fail_the_scan(tmp_path):
    """A ConfigMap is in most repositories, and its shape is not judged."""
    docs = [
        _config_map(labels="mesh"),
        _config_map(labels=["mesh"]),
        {"apiVersion": "v1", "kind": "ConfigMap"},
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": "defaults"},
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": ["x"]}},
    ]

    graph = _scan(tmp_path, _class(), _gateway(INTERNAL["aws"]), *docs)

    assert _established(graph, _private(ISTIO))


def test_class_defaults_are_a_scan_input_and_other_config_maps_are_not(tmp_path):
    (tmp_path / "defaults.yaml").write_text(
        yaml.safe_dump(_config_map()), encoding="utf-8"
    )
    (tmp_path / "settings.yaml").write_text(
        yaml.safe_dump(_config_map(labels={"app": "mesh"})), encoding="utf-8"
    )
    (tmp_path / "service.yaml").write_text(yaml.safe_dump(_service()), encoding="utf-8")

    graph = parse_k8s_manifests(str(tmp_path), provider="aws")

    assert graph.coverage.inputs == ("defaults.yaml", "service.yaml")
    assert graph.coverage.gaps == ()


# Shapes


@pytest.mark.parametrize(
    "gateway",
    [
        _gateway("internal"),
        _gateway(["internal"]),
        _gateway(infrastructure="internal"),
        _gateway(own="internal"),
        _gateway(own=["internal"]),
        _gateway(addresses="203.0.113.7"),
    ],
)
def test_invalid_shape_of_a_gateway_is_rejected(tmp_path, gateway):
    with pytest.raises(ValueError, match="app.yaml"):
        _scan(tmp_path, _class(), gateway)


def test_internal_istio_gateway_is_a_complete_scan(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    docs = [
        _service(),
        _route(),
        _class(name="istio"),
        _gateway(INTERNAL["aws"], "istio"),
    ]
    (source / "app.yaml").write_text(yaml.safe_dump_all(docs), encoding="utf-8")
    bare = tmp_path / "bare"
    bare.mkdir()
    (bare / "app.yaml").write_text(
        yaml.safe_dump_all([docs[0], docs[1], docs[3]]), encoding="utf-8"
    )

    def scan(path, *arguments):
        out = tmp_path / f"out-{path.name}-{len(arguments)}"
        result = CliRunner().invoke(
            app,
            ["scan", "--path", str(path), "--out", str(out), "--require-complete"]
            + list(arguments),
        )
        snapshot = json.loads((out / "boundaries.json").read_text(encoding="utf-8"))
        return (
            result.exit_code,
            snapshot["coverage"]["status"],
            [edge["exposure"]["state"] for edge in snapshot["edges"]],
        )

    assert scan(source, "--kubernetes-provider", "aws") == (0, "complete", ["private"])
    assert scan(source) == (1, "incomplete", ["unknown"])
    # Without the GatewayClass, nothing says which controller serves istio.
    assert scan(bare, "--kubernetes-provider", "aws") == (1, "incomplete", ["unknown"])
