"""The resources that configure the Service a controller creates for a Gateway.

An EnvoyProxy, a CiliumGatewayClassConfig, an NginxProxy, and an Istio
ConfigMap choose the type, the annotations, and the load balancer class of
that Service. A wrong private is the dangerous error, so a resource that is
absent, declared differently, or holds something the scan does not evaluate
establishes nothing.
"""

import pytest
import yaml

from boundarydiff.parsers.k8s import parse_k8s_manifests

API = "gateway.networking.k8s.io/v1"
ISTIO = "istio.io/gateway-controller"
ENVOY = "gateway.envoyproxy.io/gatewayclass-controller"
CILIUM = "io.cilium/gateway-controller"
NGINX = "gateway.nginx.org/nginx-gateway-controller"
PRODUCTS = {
    ISTIO: "Istio",
    ENVOY: "Envoy Gateway",
    CILIUM: "Cilium",
    NGINX: "NGINX Gateway Fabric",
}
AWS_SCHEME = "service.beta.kubernetes.io/aws-load-balancer-scheme"
AWS_INTERNAL = "service.beta.kubernetes.io/aws-load-balancer-internal"
INTERNAL = {AWS_SCHEME: "internal"}
FACING = {AWS_SCHEME: "internet-facing"}
OF_GKE = {"networking.gke.io/load-balancer-type": "Internal"}
SERVICE_TYPE = "networking.istio.io/service-type"
CLASS_DEFAULTS = "gateway.istio.io/defaults-for-class"
EXPOSURE_GAP = ("k8s.gateway_exposure_unknown", "edge")
UNKNOWN = ("unknown", "Gateway class or address scope not established")
UNSET = object()
ENVOY_GROUP = "gateway.envoyproxy.io"
CILIUM_GROUP = "cilium.io"
NGINX_GROUP = "gateway.nginx.org"


def _service():
    return {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "web", "namespace": "shop"},
        "spec": {"ports": [{"port": 80}]},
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


def _class(controller, parameters=UNSET):
    spec = {"controllerName": controller}
    if parameters is not UNSET:
        spec["parametersRef"] = parameters
    return {
        "apiVersion": API,
        "kind": "GatewayClass",
        "metadata": {"name": "mesh"},
        "spec": spec,
    }


def _gateway(scheme=UNSET, own=UNSET, parameters=UNSET, addresses=UNSET):
    """scheme is spec.infrastructure.annotations, own is metadata.annotations."""
    spec = {
        "gatewayClassName": "mesh",
        "listeners": [{"name": "http", "port": 80, "protocol": "HTTP"}],
    }
    if scheme is not UNSET:
        spec.setdefault("infrastructure", {})["annotations"] = scheme
    if parameters is not UNSET:
        spec.setdefault("infrastructure", {})["parametersRef"] = parameters
    if addresses is not UNSET:
        spec["addresses"] = addresses
    metadata = {"name": "edge", "namespace": "shop"}
    if own is not UNSET:
        metadata["annotations"] = own
    return {"apiVersion": API, "kind": "Gateway", "metadata": metadata, "spec": spec}


def _of_class(group, kind, name="proxy", namespace="infra"):
    """The parametersRef of a GatewayClass."""
    ref = {"group": group, "kind": kind, "name": name}
    if namespace is not UNSET:
        ref["namespace"] = namespace
    return ref


def _of_gateway(group, kind, name="own"):
    """The parametersRef of a Gateway, which is to its own namespace."""
    return {"group": group, "kind": kind, "name": name}


def _resource(api, kind, name, namespace, spec):
    return {
        "apiVersion": api,
        "kind": kind,
        "metadata": {"name": name, "namespace": namespace},
        "spec": spec,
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


def _cluster_ip(controller):
    return ("private", f"{PRODUCTS[controller]} Gateway Service type ClusterIP")


# Envoy Gateway: EnvoyProxy


ENVOY_CLASS = _of_class(ENVOY_GROUP, "EnvoyProxy")
ENVOY_OWN = _of_gateway(ENVOY_GROUP, "EnvoyProxy")


def _envoy_proxy(
    service=UNSET,
    name="proxy",
    namespace="infra",
    provider=UNSET,
    merge=UNSET,
    api="gateway.envoyproxy.io/v1alpha1",
):
    spec = {"logging": {"level": {"default": "warn"}}}
    if service is not UNSET:
        spec["provider"] = {
            "type": "Kubernetes",
            "kubernetes": {"envoyService": service},
        }
    if provider is not UNSET:
        spec["provider"] = provider
    if merge is not UNSET:
        spec["mergeGateways"] = merge
    return _resource(api, "EnvoyProxy", name, namespace, spec)


def _envoy(tmp_path, *docs, parameters=ENVOY_CLASS, gateway=None, provider="aws"):
    return _scan(
        tmp_path,
        _class(ENVOY, parameters),
        gateway or _gateway(),
        *docs,
        provider=provider,
    )


def test_envoy_proxy_of_the_class_with_an_internal_annotation_is_private(tmp_path):
    graph = _envoy(tmp_path, _envoy_proxy({"annotations": INTERNAL}))

    assert _established(graph, _private(ENVOY))
    assert "app.yaml" in graph.coverage.inputs


@pytest.mark.parametrize(
    "service",
    [
        UNSET,
        None,
        {},
        {"annotations": None},
        {"annotations": {}},
        {"annotations": FACING},
        {"type": "LoadBalancer"},
        {"type": None},
        {"patch": None},
        # Fields that do not decide where the load balancer is reached from.
        {
            "name": "edge",
            "labels": {"team": "shop"},
            "externalTrafficPolicy": "Cluster",
            "allocateLoadBalancerNodePorts": False,
            "loadBalancerSourceRanges": ["203.0.113.0/24"],
        },
    ],
)
def test_envoy_proxy_without_an_internal_scheme_is_public(tmp_path, service):
    graph = _envoy(tmp_path, _envoy_proxy(service))

    assert _established(graph, _public(ENVOY))


@pytest.mark.parametrize(
    "provider",
    [None, {"type": "Kubernetes"}, {"type": "Kubernetes", "kubernetes": None}],
)
def test_envoy_proxy_without_a_service_leaves_the_default(tmp_path, provider):
    proxy = _envoy_proxy(provider=provider)

    assert _established(_envoy(tmp_path / "a", proxy), _public(ENVOY))
    assert _established(
        _envoy(tmp_path / "b", proxy, gateway=_gateway(INTERNAL)), _private(ENVOY)
    )


def test_annotations_of_the_envoy_proxy_outweigh_those_of_the_gateway(tmp_path):
    """The controller copies those of the Gateway first."""
    assert _established(
        _envoy(
            tmp_path / "a",
            _envoy_proxy({"annotations": FACING}),
            gateway=_gateway(INTERNAL),
        ),
        _public(ENVOY),
    )
    assert _established(
        _envoy(
            tmp_path / "b",
            _envoy_proxy({"annotations": INTERNAL}),
            gateway=_gateway(FACING),
        ),
        _private(ENVOY),
    )


@pytest.mark.parametrize(
    ("of_proxy", "of_gateway"),
    [
        # Two annotations that contradict each other on the Service.
        ({AWS_INTERNAL: "false"}, INTERNAL),
        (INTERNAL, {AWS_INTERNAL: "false"}),
        (OF_GKE, UNSET),
        ({AWS_SCHEME: "private"}, UNSET),
        ({"service.beta.kubernetes.io/aws-load-balancer-type": "external"}, UNSET),
    ],
)
def test_envoy_proxy_scheme_that_is_not_established_establishes_nothing(
    tmp_path, of_proxy, of_gateway
):
    graph = _envoy(
        tmp_path, _envoy_proxy({"annotations": of_proxy}), gateway=_gateway(of_gateway)
    )

    assert _not_established(graph)


def test_envoy_proxy_load_balancer_needs_the_provider(tmp_path):
    graph = _envoy(tmp_path, _envoy_proxy({"annotations": INTERNAL}), provider=None)

    assert _not_established(graph)


@pytest.mark.parametrize("provider", [None, "aws", "gke"])
@pytest.mark.parametrize("annotations", [UNSET, FACING])
def test_envoy_proxy_cluster_ip_service_is_private(tmp_path, provider, annotations):
    """It has no address outside the cluster, whatever the provider."""
    service = {"type": "ClusterIP"}
    if annotations is not UNSET:
        service["annotations"] = annotations
    graph = _envoy(tmp_path, _envoy_proxy(service), provider=provider)

    assert _established(graph, _cluster_ip(ENVOY))


@pytest.mark.parametrize(
    "service_type", ["NodePort", "ExternalName", "clusterip", "", 1, ["ClusterIP"]]
)
@pytest.mark.parametrize("annotations", [UNSET, INTERNAL])
def test_envoy_proxy_service_of_another_type_establishes_nothing(
    tmp_path, service_type, annotations
):
    service = {"type": service_type}
    if annotations is not UNSET:
        service["annotations"] = annotations
    graph = _envoy(tmp_path, _envoy_proxy(service))

    assert _not_established(graph)


def test_envoy_proxy_load_balancer_class_chooses_its_own_default(tmp_path):
    """As for a Service: a class leaves the default to its controller, and a
    declared scheme still decides."""
    service = {"loadBalancerClass": "service.k8s.aws/nlb"}

    assert _not_established(_envoy(tmp_path / "a", _envoy_proxy(service)))
    assert _established(
        _envoy(tmp_path / "b", _envoy_proxy({**service, "annotations": INTERNAL})),
        _private(ENVOY),
    )
    assert _established(
        _envoy(
            tmp_path / "c",
            _envoy_proxy({**service, "type": "ClusterIP"}),
            provider=None,
        ),
        _cluster_ip(ENVOY),
    )


@pytest.mark.parametrize(
    "patch", [{}, {"type": "StrategicMerge", "value": {"spec": {"type": "NodePort"}}}]
)
@pytest.mark.parametrize("service_type", ["LoadBalancer", "ClusterIP"])
def test_envoy_proxy_patch_of_the_service_establishes_nothing(
    tmp_path, patch, service_type
):
    """A patch can change anything, and the scan does not apply it."""
    service = {"type": service_type, "annotations": INTERNAL, "patch": patch}

    assert _not_established(_envoy(tmp_path, _envoy_proxy(service)))


@pytest.mark.parametrize(
    "provider",
    [
        {"type": "Host"},
        {"type": "Custom"},
        {},
        {"kubernetes": {"envoyService": {"annotations": INTERNAL}}},
        {"type": None},
        {"type": ["Kubernetes"]},
    ],
)
def test_envoy_proxy_of_another_provider_establishes_nothing(tmp_path, provider):
    graph = _envoy(
        tmp_path, _envoy_proxy(provider=provider), gateway=_gateway(INTERNAL)
    )

    assert _not_established(graph)


@pytest.mark.parametrize("merge", [True, "true", 1, 0, "", {}, []])
def test_envoy_proxy_that_merges_gateways_establishes_nothing(tmp_path, merge):
    """One Service then serves every Gateway of the class."""
    proxy = _envoy_proxy({"annotations": INTERNAL}, merge=merge)

    assert _not_established(_envoy(tmp_path / "a", proxy))
    assert _not_established(
        _envoy(
            tmp_path / "b",
            _envoy_proxy({"annotations": INTERNAL}, "own", "shop", merge=merge),
            parameters=UNSET,
            gateway=_gateway(parameters=ENVOY_OWN),
        )
    )


@pytest.mark.parametrize("merge", [False, None])
def test_envoy_proxy_that_does_not_merge_gateways_decides(tmp_path, merge):
    proxy = _envoy_proxy({"annotations": INTERNAL}, merge=merge)

    assert _established(_envoy(tmp_path, proxy), _private(ENVOY))


def test_envoy_proxy_of_the_gateway_decides(tmp_path):
    graph = _envoy(
        tmp_path,
        _envoy_proxy({"annotations": INTERNAL}, "own", "shop"),
        parameters=UNSET,
        gateway=_gateway(parameters=ENVOY_OWN),
    )

    assert _established(graph, _private(ENVOY))


def test_envoy_proxy_of_the_gateway_is_in_its_namespace(tmp_path):
    graph = _envoy(
        tmp_path,
        _envoy_proxy({"annotations": INTERNAL}, "own", "infra"),
        parameters=UNSET,
        gateway=_gateway(parameters=ENVOY_OWN),
    )

    assert _not_established(graph)


@pytest.mark.parametrize("of_class", [UNSET, {"type": "ClusterIP"}])
def test_envoy_proxy_of_the_gateway_over_one_of_the_class_that_sets_none(
    tmp_path, of_class
):
    """Older versions take the one of the Gateway alone and newer ones merge
    the two. Both agree when that of the class sets no provider."""
    proxies = [
        _envoy_proxy(of_class),
        _envoy_proxy({"annotations": INTERNAL}, "own", "shop"),
    ]
    graph = _envoy(tmp_path, *proxies, gateway=_gateway(parameters=ENVOY_OWN))

    if of_class is UNSET:
        assert _established(graph, _private(ENVOY))
    else:
        assert _not_established(graph)


def test_envoy_proxy_of_the_class_that_sets_a_provider_under_one_of_the_gateway(
    tmp_path,
):
    """Also when that of the Gateway sets none: one version then creates the
    default Service and another that of the class."""
    proxies = [
        _envoy_proxy({"annotations": INTERNAL}),
        _envoy_proxy(name="own", namespace="shop"),
    ]
    graph = _envoy(tmp_path, *proxies, gateway=_gateway(parameters=ENVOY_OWN))

    assert _not_established(graph)


@pytest.mark.parametrize(
    "parameters",
    [
        _of_class(ENVOY_GROUP, "EnvoyProxy", namespace=UNSET),
        _of_class(ENVOY_GROUP, "EnvoyProxy", namespace=None),
        _of_class(ENVOY_GROUP, "EnvoyProxy", namespace="shop"),
        _of_class(ENVOY_GROUP, "EnvoyProxy", namespace=["infra"]),
        _of_class(ENVOY_GROUP, "EnvoyProxy", name="other"),
        _of_class(ENVOY_GROUP, "EnvoyProxy", name=None),
        _of_class(ENVOY_GROUP, "EnvoyProxy", name=["proxy"]),
        _of_class("example.invalid", "EnvoyProxy"),
        _of_class("", "EnvoyProxy"),
        _of_class(ENVOY_GROUP, "ConfigMap"),
        _of_class(CILIUM_GROUP, "CiliumGatewayClassConfig"),
        {},
    ],
)
def test_envoy_proxy_that_the_class_does_not_name_establishes_nothing(
    tmp_path, parameters
):
    proxy = _envoy_proxy({"annotations": INTERNAL})

    assert _not_established(_envoy(tmp_path, proxy, parameters=parameters))


@pytest.mark.parametrize(
    "parameters",
    [
        _of_gateway(ENVOY_GROUP, "EnvoyProxy", "other"),
        _of_gateway(ENVOY_GROUP, "EnvoyProxy", None),
        _of_gateway("example.invalid", "EnvoyProxy"),
        _of_gateway("", "ConfigMap"),
        _of_gateway(NGINX_GROUP, "NginxProxy"),
        {},
    ],
)
def test_envoy_proxy_that_the_gateway_does_not_name_establishes_nothing(
    tmp_path, parameters
):
    graph = _envoy(
        tmp_path,
        _envoy_proxy({"annotations": INTERNAL}, "own", "shop"),
        parameters=UNSET,
        gateway=_gateway(parameters=parameters),
    )

    assert _not_established(graph)


@pytest.mark.parametrize("api", ["example.invalid/v1", "v1", None])
def test_envoy_proxy_of_another_group_is_not_read(tmp_path, api):
    """A kind of another project of the same name. It is no way in, so it is
    no gap, and its shape is not judged."""
    other = _envoy_proxy({"annotations": INTERNAL}, api=api)
    other["spec"]["provider"] = "elsewhere"
    if api is None:
        del other["apiVersion"]

    assert _not_established(_envoy(tmp_path, other))


def test_envoy_proxy_declared_twice_alike_decides(tmp_path):
    proxy = _envoy_proxy({"annotations": INTERNAL})

    graph = _envoy(tmp_path, proxy, proxy)

    assert _exposure(graph) == _private(ENVOY)
    assert _gaps(graph) == [("k8s.node_id_collision", "EnvoyProxy infra/proxy")]


@pytest.mark.parametrize(
    "other",
    [
        {"annotations": FACING},
        {"type": "NodePort", "annotations": INTERNAL},
        {"annotations": INTERNAL, "patch": {}},
    ],
)
def test_envoy_proxy_declared_twice_differently_establishes_nothing(tmp_path, other):
    proxies = [_envoy_proxy({"annotations": INTERNAL}), _envoy_proxy(other)]
    for number, order in enumerate((proxies, proxies[::-1])):
        graph = _envoy(tmp_path / str(number), *order)

        assert _exposure(graph) == UNKNOWN
        assert _gaps(graph) == [
            EXPOSURE_GAP,
            ("k8s.node_id_collision", "EnvoyProxy infra/proxy"),
        ]


def test_class_declared_with_and_without_parameters_establishes_nothing(tmp_path):
    """Which of the two the cluster holds decides what the Service is."""
    classes = [_class(ENVOY, ENVOY_CLASS), _class(ENVOY)]
    for number, order in enumerate((classes, classes[::-1])):
        graph = _scan(
            tmp_path / str(number),
            *order,
            _gateway(),
            _envoy_proxy({"type": "ClusterIP"}),
        )

        assert _exposure(graph) == UNKNOWN
        assert _gaps(graph) == [
            EXPOSURE_GAP,
            ("k8s.node_id_collision", "GatewayClass mesh"),
        ]


def test_envoy_proxy_does_not_outweigh_an_address(tmp_path):
    """Addresses become external IPs of the Service."""
    gateway = _gateway(addresses=[{"type": "IPAddress", "value": "203.0.113.7"}])

    for number, service in enumerate(
        ({"annotations": INTERNAL}, {"type": "ClusterIP"})
    ):
        graph = _envoy(tmp_path / str(number), _envoy_proxy(service), gateway=gateway)

        assert _not_established(graph)


@pytest.mark.parametrize("controller", [ISTIO, CILIUM, NGINX])
def test_envoy_proxy_means_nothing_to_another_controller(tmp_path, controller):
    for number, placed in enumerate(("class", "gateway")):
        graph = _scan(
            tmp_path / str(number),
            _class(controller, ENVOY_CLASS if placed == "class" else UNSET),
            _gateway(parameters=ENVOY_OWN if placed == "gateway" else UNSET),
            _envoy_proxy({"type": "ClusterIP"}),
            _envoy_proxy({"type": "ClusterIP"}, "own", "shop"),
        )

        assert _not_established(graph)


@pytest.mark.parametrize(
    "spec",
    [
        "proxy",
        {"provider": "Kubernetes"},
        {"provider": {"type": "Kubernetes", "kubernetes": "service"}},
        {"provider": {"type": "Kubernetes", "kubernetes": {"envoyService": "LB"}}},
        {
            "provider": {
                "type": "Kubernetes",
                "kubernetes": {"envoyService": {"annotations": "internal"}},
            }
        },
        {
            "provider": {
                "type": "Kubernetes",
                "kubernetes": {"envoyService": {"annotations": ["internal"]}},
            }
        },
    ],
)
def test_invalid_shape_of_an_envoy_proxy_names_its_manifest(tmp_path, spec):
    """Also when nothing in the scan names it."""
    proxy = _resource(
        "gateway.envoyproxy.io/v1alpha1", "EnvoyProxy", "p", "infra", spec
    )
    (tmp_path / "proxy.yaml").write_text(yaml.safe_dump(proxy), encoding="utf-8")

    with pytest.raises(ValueError, match="proxy.yaml"):
        _scan(tmp_path, _class(ENVOY), _gateway())


def test_envoy_proxy_is_a_scan_input(tmp_path):
    (tmp_path / "proxy.yaml").write_text(
        yaml.safe_dump(_envoy_proxy()), encoding="utf-8"
    )

    graph = parse_k8s_manifests(str(tmp_path))

    assert graph.coverage.inputs == ("proxy.yaml",)
    assert graph.coverage.gaps == ()


# Cilium: CiliumGatewayClassConfig


CILIUM_CLASS = _of_class(CILIUM_GROUP, "CiliumGatewayClassConfig", "config")


def _cilium_config(
    service=UNSET, name="config", namespace="infra", api="cilium.io/v2alpha1"
):
    spec = {"httpOptions": {"grpcWebTranslation": {"enabled": False}}}
    if service is not UNSET:
        spec["service"] = service
    return _resource(api, "CiliumGatewayClassConfig", name, namespace, spec)


def _cilium(tmp_path, *docs, parameters=CILIUM_CLASS, gateway=None, provider="aws"):
    return _scan(
        tmp_path,
        _class(CILIUM, parameters),
        gateway or _gateway(),
        *docs,
        provider=provider,
    )


@pytest.mark.parametrize(
    "service",
    [
        UNSET,
        None,
        {},
        {"type": "LoadBalancer"},
        {"type": None},
        {
            "type": "LoadBalancer",
            "externalTrafficPolicy": "Local",
            "loadBalancerSourceRanges": ["203.0.113.0/24"],
            "ipFamilies": ["IPv4"],
        },
    ],
)
def test_cilium_config_with_a_load_balancer_reads_the_gateway(tmp_path, service):
    config = _cilium_config(service)

    assert _established(_cilium(tmp_path / "a", config), _public(CILIUM))
    assert _established(
        _cilium(tmp_path / "b", config, gateway=_gateway(INTERNAL)), _private(CILIUM)
    )


@pytest.mark.parametrize(
    "service_type",
    # The kind defines LoadBalancer and NodePort alone.
    ["NodePort", "ClusterIP", "ExternalName", "loadbalancer", "", 1, ["LoadBalancer"]],
)
@pytest.mark.parametrize("scheme", [UNSET, INTERNAL])
def test_cilium_config_service_of_another_type_establishes_nothing(
    tmp_path, service_type, scheme
):
    graph = _cilium(
        tmp_path, _cilium_config({"type": service_type}), gateway=_gateway(scheme)
    )

    assert _not_established(graph)


def test_cilium_config_load_balancer_class_chooses_its_own_default(tmp_path):
    config = _cilium_config({"loadBalancerClass": "io.cilium/bgp-control-plane"})

    assert _not_established(_cilium(tmp_path / "a", config))
    assert _established(
        _cilium(tmp_path / "b", config, gateway=_gateway(INTERNAL)), _private(CILIUM)
    )


def test_cilium_config_load_balancer_needs_the_provider(tmp_path):
    graph = _cilium(
        tmp_path, _cilium_config(), gateway=_gateway(INTERNAL), provider=None
    )

    assert _not_established(graph)


@pytest.mark.parametrize(
    "parameters",
    [
        _of_class(CILIUM_GROUP, "CiliumGatewayClassConfig", "config", UNSET),
        _of_class(CILIUM_GROUP, "CiliumGatewayClassConfig", "config", "shop"),
        _of_class(CILIUM_GROUP, "CiliumGatewayClassConfig", "other"),
        _of_class(CILIUM_GROUP, "CiliumGatewayClassConfig", None),
        _of_class("example.invalid", "CiliumGatewayClassConfig", "config"),
        _of_class(CILIUM_GROUP, "CiliumEnvoyConfig", "config"),
        _of_class(ENVOY_GROUP, "EnvoyProxy", "config"),
        {},
    ],
)
def test_cilium_config_that_the_class_does_not_name_establishes_nothing(
    tmp_path, parameters
):
    graph = _cilium(
        tmp_path, _cilium_config(), parameters=parameters, gateway=_gateway(INTERNAL)
    )

    assert _not_established(graph)


def test_cilium_reads_no_parameters_of_a_gateway(tmp_path):
    """Cilium takes its configuration from the class alone."""
    own = _of_gateway(CILIUM_GROUP, "CiliumGatewayClassConfig", "config")
    for number, parameters in enumerate((CILIUM_CLASS, UNSET)):
        graph = _cilium(
            tmp_path / str(number),
            _cilium_config(namespace="shop"),
            _cilium_config(),
            parameters=parameters,
            gateway=_gateway(INTERNAL, parameters=own),
        )

        assert _not_established(graph)


@pytest.mark.parametrize("api", ["example.invalid/v1", "v1", None])
def test_cilium_config_of_another_group_is_not_read(tmp_path, api):
    other = _cilium_config(api=api)
    other["spec"]["service"] = "elsewhere"
    if api is None:
        del other["apiVersion"]

    assert _not_established(_cilium(tmp_path, other))


def test_cilium_config_declared_twice(tmp_path):
    collision = ("k8s.node_id_collision", "CiliumGatewayClassConfig infra/config")
    alike = _cilium(tmp_path / "a", _cilium_config(), _cilium_config())
    differently = _cilium(
        tmp_path / "b", _cilium_config(), _cilium_config({"type": "NodePort"})
    )

    assert _exposure(alike) == _public(CILIUM)
    assert _gaps(alike) == [collision]
    assert _exposure(differently) == UNKNOWN
    assert _gaps(differently) == [EXPOSURE_GAP, collision]


@pytest.mark.parametrize("spec", ["config", {"service": "NodePort"}, {"service": []}])
def test_invalid_shape_of_a_cilium_config_names_its_manifest(tmp_path, spec):
    config = _resource("cilium.io/v2alpha1", "CiliumGatewayClassConfig", "c", "x", spec)
    (tmp_path / "config.yaml").write_text(yaml.safe_dump(config), encoding="utf-8")

    with pytest.raises(ValueError, match="config.yaml"):
        _scan(tmp_path, _class(CILIUM), _gateway())


# NGINX Gateway Fabric: NginxProxy


NGINX_CLASS = _of_class(NGINX_GROUP, "NginxProxy", "proxy", "nginx-gateway")
NGINX_OWN = _of_gateway(NGINX_GROUP, "NginxProxy")
V2 = "gateway.nginx.org/v1alpha2"


def _nginx_proxy(service=UNSET, name="proxy", namespace="nginx-gateway", api=V2):
    spec = {"kubernetes": {"deployment": {"replicas": 2}}}
    if service is not UNSET:
        spec["kubernetes"]["service"] = service
    return _resource(api, "NginxProxy", name, namespace, spec)


def _nginx(tmp_path, *docs, parameters=NGINX_CLASS, gateway=None, provider="aws"):
    return _scan(
        tmp_path,
        _class(NGINX, parameters),
        gateway or _gateway(),
        *docs,
        provider=provider,
    )


@pytest.mark.parametrize(
    "service",
    [
        UNSET,
        None,
        {},
        {"type": "LoadBalancer"},
        {"type": None},
        {"patches": []},
        {"patches": None},
        {
            "externalTrafficPolicy": "Local",
            "loadBalancerSourceRanges": ["203.0.113.0/24"],
            "nodePorts": [{"port": 30080, "listenerPort": 80}],
        },
    ],
)
def test_nginx_proxy_with_a_load_balancer_reads_the_gateway(tmp_path, service):
    proxy = _nginx_proxy(service)

    assert _established(_nginx(tmp_path / "a", proxy), _public(NGINX))
    assert _established(
        _nginx(tmp_path / "b", proxy, gateway=_gateway(INTERNAL)), _private(NGINX)
    )


def test_nginx_proxy_without_kubernetes_settings_leaves_the_default(tmp_path):
    proxy = _nginx_proxy()
    for number, kubernetes in enumerate((UNSET, None, {})):
        if kubernetes is UNSET:
            del proxy["spec"]["kubernetes"]
        else:
            proxy["spec"]["kubernetes"] = kubernetes

        graph = _nginx(tmp_path / str(number), proxy, gateway=_gateway(INTERNAL))

        assert _established(graph, _private(NGINX))


@pytest.mark.parametrize(
    "api",
    [
        # Before version 2.0, one Service made by the chart served every
        # Gateway, and the annotations of a Gateway reached no Service.
        "gateway.nginx.org/v1alpha1",
        "gateway.nginx.org/v1",
        "gateway.nginx.org/v1alpha3",
        "gateway.nginx.org/V1ALPHA2",
        "gateway.nginx.org/",
    ],
)
@pytest.mark.parametrize("scheme", [UNSET, INTERNAL])
def test_nginx_proxy_of_another_version_establishes_nothing(tmp_path, api, scheme):
    graph = _nginx(tmp_path, _nginx_proxy(api=api), gateway=_gateway(scheme))

    assert _not_established(graph)


@pytest.mark.parametrize("scheme", [UNSET, INTERNAL])
def test_nginx_class_without_an_nginx_proxy_establishes_nothing(tmp_path, scheme):
    """Nothing then says which version runs."""
    graph = _nginx(tmp_path, _nginx_proxy(), parameters=UNSET, gateway=_gateway(scheme))

    assert _not_established(graph)


@pytest.mark.parametrize("provider", [None, "azure"])
def test_nginx_proxy_cluster_ip_service_is_private(tmp_path, provider):
    graph = _nginx(tmp_path, _nginx_proxy({"type": "ClusterIP"}), provider=provider)

    assert _established(graph, _cluster_ip(NGINX))


@pytest.mark.parametrize("service_type", ["NodePort", "ExternalName", "", 1])
def test_nginx_proxy_service_of_another_type_establishes_nothing(
    tmp_path, service_type
):
    graph = _nginx(
        tmp_path, _nginx_proxy({"type": service_type}), gateway=_gateway(INTERNAL)
    )

    assert _not_established(graph)


def test_nginx_proxy_load_balancer_class_chooses_its_own_default(tmp_path):
    proxy = _nginx_proxy({"loadBalancerClass": "service.k8s.aws/nlb"})

    assert _not_established(_nginx(tmp_path / "a", proxy))
    assert _established(
        _nginx(tmp_path / "b", proxy, gateway=_gateway(INTERNAL)), _private(NGINX)
    )


@pytest.mark.parametrize("service_type", ["LoadBalancer", "ClusterIP"])
def test_nginx_proxy_patches_of_the_service_establish_nothing(tmp_path, service_type):
    patches = [{"type": "Merge", "value": {"spec": {"type": "NodePort"}}}]
    of_class = _nginx_proxy({"type": service_type, "patches": patches})
    of_gateway = _nginx_proxy({"patches": patches}, "own", "shop")

    assert _not_established(
        _nginx(tmp_path / "a", of_class, gateway=_gateway(INTERNAL))
    )
    assert _not_established(
        _nginx(
            tmp_path / "b",
            _nginx_proxy({"type": service_type}),
            of_gateway,
            gateway=_gateway(INTERNAL, parameters=NGINX_OWN),
        )
    )


@pytest.mark.parametrize(
    ("of_class", "of_gateway", "expected"),
    [
        # A field that the NginxProxy of the Gateway sets outweighs the class.
        ({"type": "LoadBalancer"}, {"type": "ClusterIP"}, _cluster_ip(NGINX)),
        ({"type": "ClusterIP"}, {"type": "LoadBalancer"}, _public(NGINX)),
        ({"type": "NodePort"}, {"type": "ClusterIP"}, _cluster_ip(NGINX)),
        # One it leaves out is that of the class.
        ({"type": "ClusterIP"}, UNSET, _cluster_ip(NGINX)),
        ({"type": "ClusterIP"}, None, _cluster_ip(NGINX)),
        (UNSET, UNSET, _public(NGINX)),
        (UNSET, {"type": "ClusterIP"}, _cluster_ip(NGINX)),
        # A service without a type is a LoadBalancer, which the API server
        # writes into the resource.
        ({"type": "ClusterIP"}, {}, _public(NGINX)),
        ({"type": "ClusterIP"}, {"externalTrafficPolicy": "Local"}, _public(NGINX)),
        ({"type": "NodePort"}, {"type": None}, _public(NGINX)),
        ({"type": "LoadBalancer"}, {"type": "NodePort"}, UNKNOWN),
        ({"type": "NodePort"}, UNSET, UNKNOWN),
        ({"loadBalancerClass": "x"}, {"type": "LoadBalancer"}, UNKNOWN),
        ({"loadBalancerClass": "x"}, {"loadBalancerClass": None}, UNKNOWN),
        ({}, {"loadBalancerClass": "x"}, UNKNOWN),
        ({"loadBalancerClass": "x"}, {"type": "ClusterIP"}, _cluster_ip(NGINX)),
    ],
)
def test_nginx_proxy_of_the_gateway_is_merged_over_that_of_the_class(
    tmp_path, of_class, of_gateway, expected
):
    graph = _nginx(
        tmp_path,
        _nginx_proxy(of_class),
        _nginx_proxy(of_gateway, "own", "shop"),
        gateway=_gateway(parameters=NGINX_OWN),
    )

    assert _exposure(graph) == expected


@pytest.mark.parametrize(
    "own",
    [
        _nginx_proxy({"type": "ClusterIP"}, "other", "shop"),
        _nginx_proxy({"type": "ClusterIP"}, "own", "nginx-gateway"),
        _nginx_proxy(
            {"type": "ClusterIP"}, "own", "shop", "gateway.nginx.org/v1alpha1"
        ),
    ],
)
def test_nginx_proxy_of_the_gateway_that_is_not_established(tmp_path, own):
    graph = _nginx(
        tmp_path, _nginx_proxy(), own, gateway=_gateway(parameters=NGINX_OWN)
    )

    assert _not_established(graph)


@pytest.mark.parametrize(
    "parameters",
    [
        _of_gateway(NGINX_GROUP, "NginxProxy", None),
        _of_gateway("example.invalid", "NginxProxy"),
        _of_gateway(NGINX_GROUP, "NginxGateway"),
        _of_gateway("", "ConfigMap"),
        {},
    ],
)
def test_nginx_proxy_that_the_gateway_does_not_name_establishes_nothing(
    tmp_path, parameters
):
    graph = _nginx(
        tmp_path,
        _nginx_proxy(),
        _nginx_proxy({"type": "ClusterIP"}, "own", "shop"),
        gateway=_gateway(parameters=parameters),
    )

    assert _not_established(graph)


@pytest.mark.parametrize(
    "parameters",
    [
        _of_class(NGINX_GROUP, "NginxProxy", "proxy", UNSET),
        _of_class(NGINX_GROUP, "NginxProxy", "proxy", "shop"),
        _of_class(NGINX_GROUP, "NginxProxy", "other", "nginx-gateway"),
        _of_class("example.invalid", "NginxProxy", "proxy", "nginx-gateway"),
        _of_class(NGINX_GROUP, "NginxGateway", "proxy", "nginx-gateway"),
        {},
    ],
)
def test_nginx_proxy_that_the_class_does_not_name_establishes_nothing(
    tmp_path, parameters
):
    graph = _nginx(tmp_path, _nginx_proxy({"type": "ClusterIP"}), parameters=parameters)

    assert _not_established(graph)


@pytest.mark.parametrize("api", ["example.invalid/v1", "v1", None])
def test_nginx_proxy_of_another_group_is_not_read(tmp_path, api):
    other = _nginx_proxy(api=api)
    other["spec"]["kubernetes"] = "elsewhere"
    if api is None:
        del other["apiVersion"]

    assert _not_established(_nginx(tmp_path, other))


def test_nginx_proxy_declared_twice(tmp_path):
    collision = ("k8s.node_id_collision", "NginxProxy nginx-gateway/proxy")
    alike = _nginx(tmp_path / "a", _nginx_proxy(), _nginx_proxy())
    differently = _nginx(
        tmp_path / "b", _nginx_proxy(), _nginx_proxy({"type": "ClusterIP"})
    )
    versions = _nginx(
        tmp_path / "c", _nginx_proxy(), _nginx_proxy(api="gateway.nginx.org/v1alpha1")
    )

    assert _exposure(alike) == _public(NGINX)
    assert _gaps(alike) == [collision]
    for graph in (differently, versions):
        assert _exposure(graph) == UNKNOWN
        assert _gaps(graph) == [EXPOSURE_GAP, collision]


@pytest.mark.parametrize(
    "spec",
    [
        "proxy",
        {"kubernetes": "service"},
        {"kubernetes": {"service": "LoadBalancer"}},
        {"kubernetes": {"service": {"patches": "all"}}},
        {"kubernetes": {"service": {"patches": {"type": "Merge"}}}},
    ],
)
def test_invalid_shape_of_an_nginx_proxy_names_its_manifest(tmp_path, spec):
    proxy = _resource(V2, "NginxProxy", "p", "x", spec)
    (tmp_path / "proxy.yaml").write_text(yaml.safe_dump(proxy), encoding="utf-8")

    with pytest.raises(ValueError, match="proxy.yaml"):
        _scan(tmp_path, _class(NGINX), _gateway())


# Istio: the ConfigMap of a Gateway and the defaults of a class


ISTIO_OWN = _of_gateway("", "ConfigMap", "options")


def _patch(annotations=UNSET, **spec):
    patch = {}
    if annotations is not UNSET:
        patch["metadata"] = {"annotations": annotations}
    if spec:
        patch["spec"] = spec
    return yaml.safe_dump(patch)


def _config_map(service=UNSET, name="options", namespace="shop", defaults_for=UNSET):
    metadata = {"name": name, "namespace": namespace}
    if defaults_for is not UNSET:
        metadata["labels"] = {CLASS_DEFAULTS: defaults_for}
    data = {"deployment": "spec:\n  replicas: 2\n"}
    if service is not UNSET:
        data["service"] = service
    return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": metadata, "data": data}


def _defaults(service=UNSET, name="defaults", namespace="istio-system", of="mesh"):
    return _config_map(service, name, namespace, of)


def _istio(tmp_path, *docs, gateway=None, provider="aws"):
    return _scan(
        tmp_path,
        _class(ISTIO),
        gateway or _gateway(parameters=ISTIO_OWN),
        *docs,
        provider=provider,
    )


def test_istio_config_map_with_an_internal_annotation_is_private(tmp_path):
    graph = _istio(tmp_path, _config_map(_patch(INTERNAL)))

    assert _established(graph, _private(ISTIO))


@pytest.mark.parametrize(
    "service",
    [
        UNSET,
        _patch(FACING),
        _patch({"team": "shop"}),
        # A key is read as text, as Kubernetes reads it.
        "metadata:\n  annotations:\n    1: internal\n",
        _patch(type="LoadBalancer"),
        # Parts of the Service that do not decide where it is reached from.
        "metadata:\n  labels:\n    team: shop\n",
        "spec:\n  ports:\n  - $patch: delete\n    port: 15021\n",
        "{}\n",
    ],
)
def test_istio_config_map_without_an_internal_scheme_is_public(tmp_path, service):
    graph = _istio(tmp_path, _config_map(service))

    assert _established(graph, _public(ISTIO))


def test_istio_config_map_without_data_leaves_the_default(tmp_path):
    config_map = _config_map()
    for number, data in enumerate((UNSET, None, {})):
        if data is UNSET:
            del config_map["data"]
        else:
            config_map["data"] = data
        gateway = _gateway(INTERNAL, parameters=ISTIO_OWN)

        graph = _istio(tmp_path / str(number), config_map, gateway=gateway)

        assert _established(graph, _private(ISTIO))


def test_istio_config_map_is_merged_over_the_annotations_of_the_gateway(tmp_path):
    cases = [
        (_patch(FACING), _public(ISTIO)),
        (_patch({"team": "shop"}), _private(ISTIO)),
        # A null value removes the annotation.
        (_patch({AWS_SCHEME: None}), _public(ISTIO)),
        (_patch({AWS_INTERNAL: "false"}), UNKNOWN),
    ]
    for number, (service, expected) in enumerate(cases):
        graph = _istio(
            tmp_path / str(number),
            _config_map(service),
            gateway=_gateway(INTERNAL, parameters=ISTIO_OWN),
        )

        assert _exposure(graph) == expected


@pytest.mark.parametrize("provider", [None, "aws"])
def test_istio_cluster_ip_service_is_private(tmp_path, provider):
    """By the patch of a ConfigMap or by the annotation of the Gateway."""
    patched = _istio(
        tmp_path / "a", _config_map(_patch(type="ClusterIP")), provider=provider
    )
    annotated = _istio(
        tmp_path / "b",
        gateway=_gateway(own={SERVICE_TYPE: "ClusterIP"}),
        provider=provider,
    )

    assert _established(patched, _cluster_ip(ISTIO))
    assert _established(annotated, _cluster_ip(ISTIO))


def test_istio_config_map_outweighs_the_service_type_of_the_gateway(tmp_path):
    cases = [
        ("ClusterIP", _patch(type="LoadBalancer"), _public(ISTIO)),
        ("NodePort", _patch(type="ClusterIP"), _cluster_ip(ISTIO)),
        ("ClusterIP", _patch(type="NodePort"), UNKNOWN),
        ("NodePort", _patch(INTERNAL), UNKNOWN),
        ("ClusterIP", _patch(FACING), _cluster_ip(ISTIO)),
    ]
    for number, (annotated, service, expected) in enumerate(cases):
        graph = _istio(
            tmp_path / str(number),
            _config_map(service),
            gateway=_gateway(own={SERVICE_TYPE: annotated}, parameters=ISTIO_OWN),
        )

        assert _exposure(graph) == expected


@pytest.mark.parametrize(
    "service",
    [
        _patch(INTERNAL, type="NodePort"),
        _patch(INTERNAL, type="ExternalName"),
        _patch(INTERNAL, type=None),
        _patch(INTERNAL, type=["ClusterIP"]),
        _patch(INTERNAL, loadBalancerClass=None),
        _patch(loadBalancerClass="service.k8s.aws/nlb"),
        # Parts of a patch that the scan does not evaluate.
        _patch(INTERNAL, externalIPs=["203.0.113.7"]),
        _patch(INTERNAL, selector={"app": "other"}),
        _patch(INTERNAL, loadBalancerIP="203.0.113.7"),
        "metadata:\n  name: other\n",
        "metadata:\n  annotations:\n    $patch: replace\n",
        # A null removes the part, and with it what the Gateway set.
        "metadata: null\n",
        "spec: null\n",
        "metadata:\n  annotations: null\n",
        "$patch: replace\n",
        "apiVersion: v1\nkind: Service\n",
        "status: {}\n",
        # Not a patch.
        "",
        "internal",
        "- spec\n",
        "spec: [",
        "metadata: annotations\n",
        "metadata:\n  annotations: internal\n",
        # Annotations are strings, and the API server refuses any other.
        f"metadata:\n  annotations:\n    {AWS_INTERNAL}: true\n",
        f"metadata:\n  annotations:\n    {AWS_SCHEME}: [internal]\n",
        "metadata:\n  annotations:\n    ~: internal\n",
        "1: internal\n",
        "spec: ClusterIP\n",
        "a: &a [1]\nb: *a\n",
        7,
        None,
        ["spec"],
        {"spec": {"type": "ClusterIP"}},
    ],
)
def test_istio_config_map_that_is_not_evaluated_establishes_nothing(tmp_path, service):
    assert _not_established(_istio(tmp_path, _config_map(service)))


def test_istio_config_map_load_balancer_class_with_a_declared_scheme(tmp_path):
    service = _patch(INTERNAL, loadBalancerClass="service.k8s.aws/nlb")

    assert _established(_istio(tmp_path, _config_map(service)), _private(ISTIO))


@pytest.mark.parametrize(
    "config_map",
    [
        _config_map(_patch(INTERNAL), name="other"),
        _config_map(_patch(INTERNAL), namespace="infra"),
    ],
)
def test_istio_config_map_that_is_absent_establishes_nothing(tmp_path, config_map):
    """Istio does not deploy the Gateway without it."""
    assert _not_established(_istio(tmp_path, config_map))


@pytest.mark.parametrize(
    "parameters",
    [
        _of_gateway("core", "ConfigMap", "options"),
        _of_gateway("v1", "ConfigMap", "options"),
        _of_gateway(None, "ConfigMap", "options"),
        _of_gateway("", "Secret", "options"),
        _of_gateway("", "ConfigMap", None),
        _of_gateway("", "ConfigMap", ["options"]),
        _of_gateway("", "ConfigMap", ""),
        _of_gateway(ENVOY_GROUP, "EnvoyProxy", "options"),
        {},
    ],
)
def test_istio_config_map_that_the_gateway_does_not_name_establishes_nothing(
    tmp_path, parameters
):
    graph = _istio(
        tmp_path, _config_map(_patch(INTERNAL)), gateway=_gateway(parameters=parameters)
    )

    assert _not_established(graph)


def test_istio_config_map_without_a_namespace_is_in_default(tmp_path):
    docs = [_service(), _route(), _gateway(parameters=ISTIO_OWN)]
    config_map = _config_map(_patch(INTERNAL))
    for doc in (*docs, config_map):
        del doc["metadata"]["namespace"]
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "app.yaml").write_text(
        yaml.safe_dump_all([*docs, _class(ISTIO), config_map]), encoding="utf-8"
    )

    graph = parse_k8s_manifests(str(tmp_path), provider="aws")

    assert _established(graph, _private(ISTIO))


def test_istio_config_map_of_another_group_is_not_read(tmp_path):
    other = _config_map(_patch(INTERNAL))
    other["apiVersion"] = "example.invalid/v1"

    assert _not_established(_istio(tmp_path, other))


def test_istio_config_map_declared_twice(tmp_path):
    alike = _istio(
        tmp_path / "a", _config_map(_patch(INTERNAL)), _config_map(_patch(INTERNAL))
    )
    differently = _istio(
        tmp_path / "b", _config_map(_patch(INTERNAL)), _config_map(_patch(FACING))
    )
    other_parts = _config_map(_patch(INTERNAL))
    other_parts["data"]["deployment"] = "spec:\n  replicas: 5\n"
    in_other_parts = _istio(tmp_path / "c", _config_map(_patch(INTERNAL)), other_parts)

    assert _established(alike, _private(ISTIO))
    assert _not_established(differently)
    # Only the patch of the Service is compared.
    assert _established(in_other_parts, _private(ISTIO))


def test_istio_config_map_does_not_outweigh_an_address(tmp_path):
    gateway = _gateway(
        parameters=ISTIO_OWN, addresses=[{"type": "Hostname", "value": "edge.shop.svc"}]
    )
    for number, service in enumerate((_patch(INTERNAL), _patch(type="ClusterIP"))):
        graph = _istio(tmp_path / str(number), _config_map(service), gateway=gateway)

        assert _not_established(graph)


def test_scheme_on_the_gateway_itself_still_establishes_nothing(tmp_path):
    """Whether Istio copies it to the Service is a setting of its own, and
    it can contradict what the ConfigMap adds."""
    graph = _istio(
        tmp_path,
        _config_map(_patch(INTERNAL)),
        gateway=_gateway(own={AWS_INTERNAL: "false"}, parameters=ISTIO_OWN),
    )

    assert _not_established(graph)


def test_istio_class_defaults_are_read(tmp_path):
    cases = [
        (_patch(INTERNAL), _private(ISTIO)),
        (_patch(FACING), _public(ISTIO)),
        (_patch(type="ClusterIP"), _cluster_ip(ISTIO)),
        (_patch(type="NodePort"), UNKNOWN),
        (_patch(INTERNAL, externalIPs=["203.0.113.7"]), UNKNOWN),
        (UNSET, _public(ISTIO)),
    ]
    for number, (service, expected) in enumerate(cases):
        graph = _istio(tmp_path / str(number), _defaults(service), gateway=_gateway())

        assert _exposure(graph) == expected


def test_istio_config_map_of_the_gateway_is_applied_after_the_defaults(tmp_path):
    cases = [
        (_patch(INTERNAL), _patch(FACING), _public(ISTIO)),
        (_patch(FACING), _patch(INTERNAL), _private(ISTIO)),
        (_patch(type="ClusterIP"), _patch(type="LoadBalancer"), _public(ISTIO)),
        (_patch(type="NodePort"), _patch(type="ClusterIP"), _cluster_ip(ISTIO)),
        (_patch(INTERNAL), UNSET, _private(ISTIO)),
        (_patch(INTERNAL), _patch({"team": "shop"}), _private(ISTIO)),
        (_patch(INTERNAL, externalIPs=["203.0.113.7"]), _patch(INTERNAL), UNKNOWN),
    ]
    for number, (defaults, own, expected) in enumerate(cases):
        graph = _istio(tmp_path / str(number), _defaults(defaults), _config_map(own))

        assert _exposure(graph) == expected


def test_istio_service_type_of_the_gateway_is_under_the_defaults(tmp_path):
    graph = _istio(
        tmp_path,
        _defaults(_patch(type="LoadBalancer")),
        gateway=_gateway(own={SERVICE_TYPE: "ClusterIP"}),
    )

    assert _established(graph, _public(ISTIO))


@pytest.mark.parametrize(
    "defaults",
    [
        # Istio reads the defaults in its root namespace. Another namespace
        # can be that of an installation that renamed it.
        [_defaults(_patch(INTERNAL), namespace="shop")],
        [_defaults(_patch(INTERNAL), namespace="istio")],
        # The order of two is not defined.
        [_defaults(_patch(INTERNAL)), _defaults(_patch(INTERNAL), name="more")],
        [_defaults(_patch(INTERNAL)), _defaults(_patch(FACING))],
        [_defaults(_patch(INTERNAL)), _defaults(name="other", namespace="shop")],
    ],
)
def test_istio_class_defaults_that_are_not_established(tmp_path, defaults):
    assert _not_established(_istio(tmp_path, *defaults, gateway=_gateway()))


def test_istio_class_defaults_declared_twice_alike_decide(tmp_path):
    graph = _istio(
        tmp_path,
        _defaults(_patch(INTERNAL)),
        _defaults(_patch(INTERNAL)),
        gateway=_gateway(),
    )

    assert _established(graph, _private(ISTIO))


def test_istio_class_defaults_of_another_class_are_not_applied(tmp_path):
    graph = _istio(
        tmp_path,
        _defaults(_patch(type="ClusterIP"), of="other"),
        _defaults(_patch(type="ClusterIP"), name="more", namespace="shop", of="other"),
        gateway=_gateway(INTERNAL),
    )

    assert _established(graph, _private(ISTIO))


@pytest.mark.parametrize("controller", [ENVOY, CILIUM])
def test_istio_config_maps_mean_nothing_to_another_controller(tmp_path, controller):
    defaults = _scan(
        tmp_path / "a",
        _class(controller),
        _gateway(INTERNAL),
        _defaults(_patch(type="NodePort")),
    )
    named = _scan(
        tmp_path / "b",
        _class(controller),
        _gateway(INTERNAL, parameters=ISTIO_OWN),
        _config_map(_patch(INTERNAL)),
    )

    assert _established(defaults, _private(controller))
    assert _not_established(named)


def test_istio_class_with_parameters_establishes_nothing(tmp_path):
    """Istio reads none on a class."""
    graph = _scan(
        tmp_path,
        _class(ISTIO, _of_class("", "ConfigMap", "options", "shop")),
        _gateway(INTERNAL),
        _config_map(_patch(INTERNAL)),
    )

    assert _not_established(graph)


def test_config_map_that_a_gateway_names_is_a_scan_input(tmp_path):
    files = {
        "gateway.yaml": [
            _service(),
            _route(),
            _class(ISTIO),
            _gateway(parameters=ISTIO_OWN),
        ],
        "options.yaml": [_config_map(_patch(INTERNAL))],
        "defaults.yaml": [_defaults()],
        "settings.yaml": [_config_map(name="settings")],
        "elsewhere.yaml": [_config_map(namespace="infra")],
    }
    for name, docs in files.items():
        (tmp_path / name).write_text(yaml.safe_dump_all(docs), encoding="utf-8")

    graph = parse_k8s_manifests(str(tmp_path), provider="aws")

    assert graph.coverage.inputs == ("defaults.yaml", "gateway.yaml", "options.yaml")
    assert _established(graph, _private(ISTIO))


def test_config_map_of_any_shape_does_not_fail_the_scan(tmp_path):
    """A ConfigMap is in most repositories, and only one that a Gateway names
    or that holds class defaults is read."""
    docs = [
        {"apiVersion": "v1", "kind": "ConfigMap"},
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": "options"},
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": ["x"]}},
        {**_config_map(), "data": "service"},
        {**_config_map(), "data": ["service"]},
        {**_config_map(name="more"), "data": {"service": {"spec": {}}}},
        {**_defaults(), "data": "service"},
        {**_config_map(), "metadata": {"name": "options", "namespace": ["shop"]}},
    ]

    graph = _istio(tmp_path, *docs)

    assert _not_established(graph)
