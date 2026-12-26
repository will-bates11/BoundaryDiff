"""Patches of the Service of a Gateway, merged Gateways, and an EnvoyProxy
on both the GatewayClass and the Gateway.

A patch is applied only where the scan can say what the Service is
afterwards: its annotations and its load balancer class. A patch of anything
else, or of a type that is not applied, establishes nothing.
"""

import pytest
import yaml

from boundarydiff.parsers.k8s import parse_k8s_manifests

API = "gateway.networking.k8s.io/v1"
ISTIO = "istio.io/gateway-controller"
ENVOY = "gateway.envoyproxy.io/gatewayclass-controller"
NGINX = "gateway.nginx.org/nginx-gateway-controller"
PRODUCTS = {ISTIO: "Istio", ENVOY: "Envoy Gateway", NGINX: "NGINX Gateway Fabric"}
AWS_SCHEME = "service.beta.kubernetes.io/aws-load-balancer-scheme"
AWS_INTERNAL = "service.beta.kubernetes.io/aws-load-balancer-internal"
INTERNAL = {AWS_SCHEME: "internal"}
FACING = {AWS_SCHEME: "internet-facing"}
EXPOSURE_GAP = ("k8s.gateway_exposure_unknown", "edge")
UNKNOWN = ("unknown", "Gateway class or address scope not established")
UNSET = object()
ENVOY_GROUP = "gateway.envoyproxy.io"
NGINX_GROUP = "gateway.nginx.org"
ENVOY_CLASS = {
    "group": ENVOY_GROUP,
    "kind": "EnvoyProxy",
    "name": "proxy",
    "namespace": "infra",
}
ENVOY_OWN = {"group": ENVOY_GROUP, "kind": "EnvoyProxy", "name": "own"}
NGINX_CLASS = {
    "group": NGINX_GROUP,
    "kind": "NginxProxy",
    "name": "proxy",
    "namespace": "infra",
}
NGINX_OWN = {"group": NGINX_GROUP, "kind": "NginxProxy", "name": "own"}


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


def _gateway(scheme=UNSET, parameters=UNSET, addresses=UNSET):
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
    return {
        "apiVersion": API,
        "kind": "Gateway",
        "metadata": {"name": "edge", "namespace": "shop"},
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


def _annotated(annotations):
    """The value of a patch that sets annotations."""
    return {"metadata": {"annotations": annotations}}


# What a patch of any controller may hold. Each case that establishes nothing
# also sets the internal annotation, so it is the other part that decides.
PATCH_NOT_EVALUATED = [
    # The Service the controller built holds fields of its type, so whether
    # a patched type gives a Service the API server takes is not known.
    {**_annotated(INTERNAL), "spec": {"type": "ClusterIP"}},
    {**_annotated(INTERNAL), "spec": {"type": "LoadBalancer"}},
    {**_annotated(INTERNAL), "spec": {"type": "NodePort"}},
    {**_annotated(INTERNAL), "spec": {"ports": [{"port": 80}]}},
    {**_annotated(INTERNAL), "spec": {"externalIPs": ["203.0.113.7"]}},
    {**_annotated(INTERNAL), "spec": {"selector": {"app": "other"}}},
    {**_annotated(INTERNAL), "spec": {"externalTrafficPolicy": "Local"}},
    {**_annotated(INTERNAL), "spec": {"loadBalancerClass": None}},
    # No Service can hold these. NGINX Gateway Fabric then creates the
    # Service without the patch, and with it without the annotation.
    {**_annotated(INTERNAL), "spec": {"loadBalancerClass": 5}},
    {**_annotated(INTERNAL), "spec": {"loadBalancerClass": True}},
    {**_annotated(INTERNAL), "spec": {"loadBalancerClass": ["nlb"]}},
    {**_annotated(INTERNAL), "spec": {"loadBalancerClass": {"name": "nlb"}}},
    {**_annotated(INTERNAL), "spec": None},
    {**_annotated(INTERNAL), "spec": ["type"]},
    {**_annotated(INTERNAL), "status": {}},
    {**_annotated(INTERNAL), "apiVersion": "v1", "kind": "Service"},
    {**_annotated(INTERNAL), "$patch": "replace"},
    {"metadata": {"annotations": INTERNAL, "name": "other"}},
    {"metadata": {"annotations": INTERNAL, "namespace": "other"}},
    {"metadata": {"annotations": INTERNAL, "$retainKeys": ["annotations"]}},
    {"metadata": {"annotations": {**INTERNAL, "$patch": "replace"}}},
    # A value the API server refuses. The controller then drops the patch or
    # leaves the Service as it was.
    {"metadata": {"annotations": {**INTERNAL, "team": 5}}},
    {"metadata": {"annotations": {**INTERNAL, "team": True}}},
    {"metadata": {"annotations": {**INTERNAL, "team": ["shop"]}}},
    {"metadata": {"annotations": INTERNAL, "labels": None}},
    {"metadata": {"annotations": INTERNAL, "labels": "shop"}},
    {"metadata": {"annotations": INTERNAL, "labels": ["shop"]}},
    {"metadata": {"annotations": INTERNAL, "labels": {"team": 5}}},
    {"metadata": {"annotations": INTERNAL, "labels": {"team": {"a": "b"}}}},
    {"metadata": None},
    {"metadata": {"annotations": None}},
    {"metadata": {"annotations": "internal"}},
    {"metadata": ["annotations"]},
]
PATCH_WITHOUT_A_SCHEME = [
    {},
    {"metadata": {}},
    {"spec": {}},
    _annotated({}),
    _annotated({"team": "shop"}),
    _annotated(FACING),
    {"metadata": {"labels": {"team": "shop"}}},
    {"metadata": {"labels": {"team": None}}},
    {"metadata": {"labels": {}}},
]


# Envoy Gateway: envoyService.patch


def _envoy_proxy(
    service=UNSET,
    name="proxy",
    namespace="infra",
    merge=UNSET,
    merge_type=UNSET,
    provider=UNSET,
):
    spec = {}
    if service is not UNSET:
        spec["provider"] = {
            "type": "Kubernetes",
            "kubernetes": {"envoyService": service},
        }
    if provider is not UNSET:
        spec["provider"] = provider
    if merge is not UNSET:
        spec["mergeGateways"] = merge
    if merge_type is not UNSET:
        spec["mergeType"] = merge_type
    return {
        "apiVersion": "gateway.envoyproxy.io/v1alpha1",
        "kind": "EnvoyProxy",
        "metadata": {"name": name, "namespace": namespace},
        "spec": spec,
    }


def _envoy_patch(value=UNSET, patch_type=UNSET, **service):
    patch = {}
    if patch_type is not UNSET:
        patch["type"] = patch_type
    if value is not UNSET:
        patch["value"] = value
    return {**service, "patch": patch}


def _envoy(tmp_path, *docs, parameters=ENVOY_CLASS, gateway=None, provider="aws"):
    return _scan(
        tmp_path,
        _class(ENVOY, parameters),
        gateway or _gateway(),
        *docs,
        provider=provider,
    )


@pytest.mark.parametrize("patch_type", [UNSET, None, "StrategicMerge", "JSONMerge"])
def test_envoy_patch_with_an_internal_annotation_is_private(tmp_path, patch_type):
    service = _envoy_patch(_annotated(INTERNAL), patch_type)

    assert _established(_envoy(tmp_path, _envoy_proxy(service)), _private(ENVOY))


@pytest.mark.parametrize("value", PATCH_WITHOUT_A_SCHEME)
def test_envoy_patch_without_an_internal_scheme_is_public(tmp_path, value):
    graph = _envoy(tmp_path, _envoy_proxy(_envoy_patch(value)))

    assert _established(graph, _public(ENVOY))


@pytest.mark.parametrize("value", PATCH_NOT_EVALUATED)
@pytest.mark.parametrize("patch_type", ["StrategicMerge", "JSONMerge"])
def test_envoy_patch_of_what_is_not_evaluated_establishes_nothing(
    tmp_path, patch_type, value
):
    graph = _envoy(tmp_path, _envoy_proxy(_envoy_patch(value, patch_type)))

    assert _not_established(graph)


@pytest.mark.parametrize(
    "patch_type",
    ["Replace", "JSONPatch", "Merge", "strategicmerge", "", 1, True, ["JSONMerge"]],
)
def test_envoy_patch_of_another_type_is_not_applied(tmp_path, patch_type):
    """Envoy Gateway defines StrategicMerge and JSONMerge."""
    service = _envoy_patch(_annotated(INTERNAL), patch_type)

    assert _not_established(_envoy(tmp_path, _envoy_proxy(service)))


@pytest.mark.parametrize(
    "patch",
    [
        {},
        {"type": "StrategicMerge"},
        {"value": None},
        {"value": [_annotated(INTERNAL)]},
        {"value": "metadata"},
        {"value": 5},
        {"value": True},
        {"value": ""},
        {"value": 0},
        {"value": False},
        {"value": []},
    ],
)
def test_envoy_patch_without_an_object_establishes_nothing(tmp_path, patch):
    """The value is required, and both types patch an object with one."""
    service = {"annotations": INTERNAL, "patch": patch}

    assert _not_established(_envoy(tmp_path, _envoy_proxy(service)))


def test_envoy_patch_is_applied_after_the_annotations_of_the_proxy(tmp_path):
    cases = [
        (INTERNAL, UNSET, _annotated({AWS_SCHEME: None}), _public(ENVOY)),
        (FACING, UNSET, _annotated(INTERNAL), _private(ENVOY)),
        (UNSET, INTERNAL, _annotated(FACING), _public(ENVOY)),
        (UNSET, INTERNAL, _annotated({"team": "shop"}), _private(ENVOY)),
        (UNSET, INTERNAL, _annotated({AWS_SCHEME: None}), _public(ENVOY)),
        # Two annotations that contradict each other on the Service.
        (INTERNAL, UNSET, _annotated({AWS_INTERNAL: "false"}), UNKNOWN),
    ]
    for number, (of_proxy, of_gateway, value, expected) in enumerate(cases):
        service = _envoy_patch(value)
        if of_proxy is not UNSET:
            service["annotations"] = of_proxy
        graph = _envoy(
            tmp_path / str(number), _envoy_proxy(service), gateway=_gateway(of_gateway)
        )

        assert _exposure(graph) == expected


def test_envoy_patch_of_the_load_balancer_class(tmp_path):
    named = {"spec": {"loadBalancerClass": "service.k8s.aws/nlb"}}
    cases = [
        (_envoy_patch(named), UNKNOWN),
        (_envoy_patch({**named, **_annotated(INTERNAL)}), _private(ENVOY)),
        (_envoy_patch(named, annotations=INTERNAL), _private(ENVOY)),
        (
            _envoy_patch({"spec": {"loadBalancerClass": ""}}, loadBalancerClass="x"),
            _public(ENVOY),
        ),
        (_envoy_patch({"spec": {"loadBalancerClass": ["x"]}}), UNKNOWN),
    ]
    for number, (service, expected) in enumerate(cases):
        graph = _envoy(tmp_path / str(number), _envoy_proxy(service))

        assert _exposure(graph) == expected


@pytest.mark.parametrize("provider", [None, "aws"])
def test_envoy_patch_of_annotations_leaves_a_cluster_ip_private(tmp_path, provider):
    service = _envoy_patch(_annotated(FACING), type="ClusterIP")
    graph = _envoy(tmp_path, _envoy_proxy(service), provider=provider)

    assert _established(graph, _cluster_ip(ENVOY))


def test_envoy_patch_of_what_is_not_evaluated_on_a_cluster_ip(tmp_path):
    service = _envoy_patch({"spec": {"type": "LoadBalancer"}}, type="ClusterIP")

    assert _not_established(_envoy(tmp_path, _envoy_proxy(service)))


def test_envoy_patch_of_the_proxy_of_a_gateway(tmp_path):
    graph = _envoy(
        tmp_path,
        _envoy_proxy(_envoy_patch(_annotated(INTERNAL)), "own", "shop"),
        parameters=UNSET,
        gateway=_gateway(parameters=ENVOY_OWN),
    )

    assert _established(graph, _private(ENVOY))


def test_envoy_proxy_declared_twice_with_another_patch_establishes_nothing(tmp_path):
    collision = ("k8s.node_id_collision", "EnvoyProxy infra/proxy")
    proxies = [
        _envoy_proxy(_envoy_patch(_annotated(INTERNAL))),
        _envoy_proxy(_envoy_patch(_annotated(INTERNAL), "JSONMerge")),
    ]
    alike = _envoy(tmp_path / "a", proxies[0], proxies[0])
    differently = _envoy(tmp_path / "b", *proxies)

    assert _exposure(alike) == _private(ENVOY)
    assert _gaps(alike) == [collision]
    assert _exposure(differently) == UNKNOWN
    assert _gaps(differently) == [EXPOSURE_GAP, collision]


@pytest.mark.parametrize("patch", ["metadata", ["metadata"], 5, True])
def test_invalid_shape_of_an_envoy_patch_names_its_manifest(tmp_path, patch):
    proxy = _envoy_proxy({"patch": patch})
    (tmp_path / "proxy.yaml").write_text(yaml.safe_dump(proxy), encoding="utf-8")

    with pytest.raises(ValueError, match="proxy.yaml"):
        _scan(tmp_path, _class(ENVOY), _gateway())


# Envoy Gateway: an EnvoyProxy on the GatewayClass and on the Gateway


def _both(tmp_path, of_class, of_gateway, merge_type=UNSET, class_merge_type=UNSET):
    return _envoy(
        tmp_path,
        _envoy_proxy(of_class, merge_type=class_merge_type),
        _envoy_proxy(of_gateway, "own", "shop", merge_type=merge_type),
        gateway=_gateway(parameters=ENVOY_OWN),
    )


@pytest.mark.parametrize("merge_type", [UNSET, None, "Replace"])
def test_envoy_proxy_of_the_gateway_replaces_that_of_the_class(tmp_path, merge_type):
    """Every release takes that of the Gateway alone unless it asks for a
    merge."""
    cases = [
        ({"type": "ClusterIP"}, {"annotations": INTERNAL}, _private(ENVOY)),
        ({"annotations": INTERNAL}, UNSET, _public(ENVOY)),
        ({"annotations": INTERNAL}, {"annotations": FACING}, _public(ENVOY)),
        ({"annotations": INTERNAL}, {}, _public(ENVOY)),
        ({"type": "NodePort"}, {"type": "ClusterIP"}, _cluster_ip(ENVOY)),
        ({"type": "ClusterIP"}, {"type": "NodePort"}, UNKNOWN),
        (_envoy_patch({"status": {}}), {"annotations": INTERNAL}, _private(ENVOY)),
        (UNSET, {"annotations": INTERNAL}, _private(ENVOY)),
    ]
    for number, (of_class, of_gateway, expected) in enumerate(cases):
        graph = _both(tmp_path / str(number), of_class, of_gateway, merge_type)

        assert _exposure(graph) == expected


@pytest.mark.parametrize(
    "merge_type", ["StrategicMerge", "JSONMerge", "replace", "", 1, True, ["Replace"]]
)
def test_envoy_proxy_of_the_gateway_that_asks_for_a_merge(tmp_path, merge_type):
    """Release 1.8 and later merge it with that of the class, and earlier
    ones do not know the field. Both give the same Service when that of the
    class sets no provider."""
    with_provider = _both(
        tmp_path / "a", {"type": "ClusterIP"}, {"annotations": INTERNAL}, merge_type
    )
    with_one_alike = _both(
        tmp_path / "b",
        {"annotations": INTERNAL},
        {"annotations": INTERNAL},
        merge_type,
    )
    without = _both(tmp_path / "c", UNSET, {"annotations": INTERNAL}, merge_type)

    assert _not_established(with_provider)
    assert _not_established(with_one_alike)
    assert _established(without, _private(ENVOY))


@pytest.mark.parametrize("class_merge_type", ["StrategicMerge", "JSONMerge", "Replace"])
def test_merge_type_of_the_class_proxy_does_not_merge_it_with_that_of_the_gateway(
    tmp_path, class_merge_type
):
    """It says how that of the class is laid over the defaults of the
    installation."""
    both = _both(
        tmp_path / "a",
        {"type": "ClusterIP"},
        {"annotations": INTERNAL},
        class_merge_type=class_merge_type,
    )
    alone = _envoy(
        tmp_path / "b",
        _envoy_proxy({"annotations": INTERNAL}, merge_type=class_merge_type),
    )

    assert _established(both, _private(ENVOY))
    assert _established(alone, _private(ENVOY))


# Envoy Gateway: merged Gateways


@pytest.mark.parametrize("provider", [None, "aws"])
@pytest.mark.parametrize("scheme", [UNSET, FACING])
def test_merged_gateways_on_a_cluster_ip_service_are_private(
    tmp_path, provider, scheme
):
    """No Gateway of the class can change the type of the one Service."""
    proxy = _envoy_proxy({"type": "ClusterIP"}, merge=True)
    graph = _envoy(tmp_path, proxy, gateway=_gateway(scheme), provider=provider)

    assert _established(graph, _cluster_ip(ENVOY))


@pytest.mark.parametrize(
    "service",
    [
        UNSET,
        {},
        {"annotations": INTERNAL},
        {"type": "LoadBalancer", "annotations": INTERNAL},
        {"type": "NodePort"},
        _envoy_patch(_annotated(INTERNAL)),
    ],
)
def test_merged_gateways_on_another_service_establish_nothing(tmp_path, service):
    """The one Service takes its annotations from whichever Gateway of the
    class the controller handles last, in the scan or not."""
    proxy = _envoy_proxy(service, merge=True)
    graph = _envoy(tmp_path, proxy, gateway=_gateway(INTERNAL))

    assert _not_established(graph)


def test_merged_gateways_take_the_proxy_of_the_class_alone(tmp_path):
    """Envoy Gateway does not read the parameters of a merged Gateway."""
    cases = [
        ({"type": "ClusterIP"}, {"annotations": INTERNAL}, _cluster_ip(ENVOY)),
        ({"annotations": INTERNAL}, {"type": "ClusterIP"}, UNKNOWN),
        ({"type": "ClusterIP"}, None, _cluster_ip(ENVOY)),
    ]
    for number, (of_class, of_gateway, expected) in enumerate(cases):
        docs = [_envoy_proxy(of_class, merge=True)]
        if of_gateway is not None:
            docs.append(_envoy_proxy(of_gateway, "own", "shop"))
        graph = _envoy(
            tmp_path / str(number), *docs, gateway=_gateway(parameters=ENVOY_OWN)
        )

        assert _exposure(graph) == expected


def test_merged_gateways_with_a_patch(tmp_path):
    evaluated = _envoy_patch(_annotated(FACING), type="ClusterIP")
    other = _envoy_patch({"spec": {"externalIPs": ["203.0.113.7"]}}, type="ClusterIP")

    assert _established(
        _envoy(tmp_path / "a", _envoy_proxy(evaluated, merge=True)), _cluster_ip(ENVOY)
    )
    assert _not_established(_envoy(tmp_path / "b", _envoy_proxy(other, merge=True)))


@pytest.mark.parametrize("merge", ["true", 1, "", 0, {}, []])
def test_merge_setting_that_is_no_boolean_establishes_nothing(tmp_path, merge):
    proxy = _envoy_proxy({"type": "ClusterIP"}, merge=merge)

    assert _not_established(_envoy(tmp_path, proxy))


def test_merge_setting_is_read_on_the_proxy_of_the_class_alone(tmp_path):
    """Envoy Gateway reads it there. The scan does not vouch for one that
    is set on the EnvoyProxy of a Gateway."""
    graph = _envoy(
        tmp_path,
        _envoy_proxy({"type": "ClusterIP"}, "own", "shop", merge=True),
        parameters=UNSET,
        gateway=_gateway(parameters=ENVOY_OWN),
    )

    assert _not_established(graph)


def test_merged_gateways_of_another_provider_establish_nothing(tmp_path):
    proxy = _envoy_proxy(provider={"type": "Host"}, merge=True)

    assert _not_established(_envoy(tmp_path, proxy))


def test_merged_gateways_with_an_address_establish_nothing(tmp_path):
    gateway = _gateway(addresses=[{"type": "IPAddress", "value": "203.0.113.7"}])
    proxy = _envoy_proxy({"type": "ClusterIP"}, merge=True)

    assert _not_established(_envoy(tmp_path, proxy, gateway=gateway))


# NGINX Gateway Fabric: kubernetes.service.patches


V2 = "gateway.nginx.org/v1alpha2"


def _nginx_proxy(service=UNSET, name="proxy", namespace="infra"):
    spec = {"kubernetes": {}}
    if service is not UNSET:
        spec["kubernetes"]["service"] = service
    return {
        "apiVersion": V2,
        "kind": "NginxProxy",
        "metadata": {"name": name, "namespace": namespace},
        "spec": spec,
    }


def _entry(value=UNSET, patch_type=UNSET):
    entry = {}
    if patch_type is not UNSET:
        entry["type"] = patch_type
    if value is not UNSET:
        entry["value"] = value
    return entry


def _nginx(tmp_path, *docs, gateway=None, provider="aws"):
    return _scan(
        tmp_path,
        _class(NGINX, NGINX_CLASS),
        gateway or _gateway(),
        *docs,
        provider=provider,
    )


@pytest.mark.parametrize("patch_type", [UNSET, None, "StrategicMerge", "Merge"])
def test_nginx_patch_with_an_internal_annotation_is_private(tmp_path, patch_type):
    service = {"patches": [_entry(_annotated(INTERNAL), patch_type)]}

    assert _established(_nginx(tmp_path, _nginx_proxy(service)), _private(NGINX))


@pytest.mark.parametrize("value", PATCH_WITHOUT_A_SCHEME)
def test_nginx_patch_without_an_internal_scheme_is_public(tmp_path, value):
    graph = _nginx(tmp_path, _nginx_proxy({"patches": [_entry(value)]}))

    assert _established(graph, _public(NGINX))


@pytest.mark.parametrize("value", PATCH_NOT_EVALUATED)
@pytest.mark.parametrize("patch_type", ["StrategicMerge", "Merge"])
def test_nginx_patch_of_what_is_not_evaluated_establishes_nothing(
    tmp_path, patch_type, value
):
    service = {"patches": [_entry(value, patch_type)]}

    assert _not_established(_nginx(tmp_path, _nginx_proxy(service)))


@pytest.mark.parametrize(
    "entry",
    [
        _entry(
            [{"op": "add", "path": "/metadata/annotations", "value": INTERNAL}],
            "JSONPatch",
        ),
        _entry(_annotated(INTERNAL), "JSONPatch"),
        _entry(_annotated(INTERNAL), "JSONMerge"),
        _entry(_annotated(INTERNAL), "merge"),
        _entry(_annotated(INTERNAL), ""),
        _entry(_annotated(INTERNAL), 1),
        _entry(_annotated(INTERNAL), ["Merge"]),
        _entry([_annotated(INTERNAL)]),
        _entry("metadata", "Merge"),
        _entry(5),
        _entry(True),
        # No value at all is passed over, and these are values.
        _entry(""),
        _entry(0),
        _entry(False),
        _entry([]),
    ],
)
def test_nginx_patch_that_is_not_applied_establishes_nothing(tmp_path, entry):
    """A JSON patch is a list of operations, which the scan does not run."""
    before = _nginx(
        tmp_path / "a", _nginx_proxy({"patches": [entry, _entry(_annotated(INTERNAL))]})
    )
    after = _nginx(
        tmp_path / "b", _nginx_proxy({"patches": [_entry(_annotated(INTERNAL)), entry]})
    )

    assert _not_established(before)
    assert _not_established(after)


def test_nginx_patches_are_applied_in_order(tmp_path):
    cases = [
        ([_annotated(INTERNAL), _annotated({AWS_SCHEME: None})], _public(NGINX)),
        ([_annotated(FACING), _annotated(INTERNAL)], _private(NGINX)),
        ([_annotated(INTERNAL), _annotated(FACING)], _public(NGINX)),
        ([_annotated(INTERNAL), _annotated({"team": "shop"})], _private(NGINX)),
        ([_annotated(INTERNAL), _annotated({AWS_INTERNAL: "false"})], UNKNOWN),
    ]
    for number, (values, expected) in enumerate(cases):
        service = {"patches": [_entry(value) for value in values]}
        graph = _nginx(tmp_path / str(number), _nginx_proxy(service))

        assert _exposure(graph) == expected


@pytest.mark.parametrize(
    "entry",
    [_entry(), _entry(None), _entry(patch_type="Merge"), _entry(None, "JSONPatch")],
)
def test_nginx_patch_without_a_value_is_skipped(tmp_path, entry):
    """The controller passes over it, whatever its type."""
    alone = _nginx(tmp_path / "a", _nginx_proxy({"patches": [entry]}))
    with_one = _nginx(
        tmp_path / "b", _nginx_proxy({"patches": [entry, _entry(_annotated(INTERNAL))]})
    )

    assert _established(alone, _public(NGINX))
    assert _established(with_one, _private(NGINX))


def test_nginx_patch_is_applied_over_the_annotations_of_the_gateway(tmp_path):
    cases = [
        (_annotated(FACING), _public(NGINX)),
        (_annotated({AWS_SCHEME: None}), _public(NGINX)),
        (_annotated({"team": "shop"}), _private(NGINX)),
    ]
    for number, (value, expected) in enumerate(cases):
        graph = _nginx(
            tmp_path / str(number),
            _nginx_proxy({"patches": [_entry(value)]}),
            gateway=_gateway(INTERNAL),
        )

        assert _exposure(graph) == expected


def test_nginx_patch_of_the_load_balancer_class(tmp_path):
    named = {"spec": {"loadBalancerClass": "service.k8s.aws/nlb"}}
    cases = [
        ({"patches": [_entry(named)]}, UNKNOWN),
        ({"patches": [_entry({**named, **_annotated(INTERNAL)})]}, _private(NGINX)),
        (
            {
                "loadBalancerClass": "x",
                "patches": [_entry({"spec": {"loadBalancerClass": ""}})],
            },
            _public(NGINX),
        ),
    ]
    for number, (service, expected) in enumerate(cases):
        graph = _nginx(tmp_path / str(number), _nginx_proxy(service))

        assert _exposure(graph) == expected


@pytest.mark.parametrize("provider", [None, "aws"])
def test_nginx_patch_of_annotations_leaves_a_cluster_ip_private(tmp_path, provider):
    service = {"type": "ClusterIP", "patches": [_entry(_annotated(FACING))]}
    graph = _nginx(tmp_path, _nginx_proxy(service), provider=provider)

    assert _established(graph, _cluster_ip(NGINX))


def test_nginx_patches_of_the_gateway_or_of_the_class(tmp_path):
    internal = [_entry(_annotated(INTERNAL))]
    facing = [_entry(_annotated(FACING))]
    cases = [
        # Those of the class apply when the NginxProxy of the Gateway has none.
        ({"patches": internal}, UNSET, _private(NGINX)),
        ({"patches": internal}, {}, _private(NGINX)),
        ({"patches": internal}, {"patches": []}, _private(NGINX)),
        ({"patches": internal}, {"patches": None}, _private(NGINX)),
        ({}, {"patches": internal}, _private(NGINX)),
        (UNSET, {"patches": internal}, _private(NGINX)),
        ({"patches": []}, {"patches": internal}, _private(NGINX)),
        # How two lists are laid over each other depends on their entries.
        ({"patches": facing}, {"patches": internal}, UNKNOWN),
        ({"patches": internal}, {"patches": internal}, UNKNOWN),
        ({"patches": internal}, {"patches": [_entry()]}, UNKNOWN),
    ]
    for number, (of_class, of_gateway, expected) in enumerate(cases):
        graph = _nginx(
            tmp_path / str(number),
            _nginx_proxy(of_class),
            _nginx_proxy(of_gateway, "own", "shop"),
            gateway=_gateway(parameters=NGINX_OWN),
        )

        assert _exposure(graph) == expected


@pytest.mark.parametrize(
    "patches", ["all", {"type": "Merge"}, ["metadata"], [5], [[_annotated(INTERNAL)]]]
)
def test_invalid_shape_of_nginx_patches_names_its_manifest(tmp_path, patches):
    proxy = _nginx_proxy({"patches": patches})
    (tmp_path / "proxy.yaml").write_text(yaml.safe_dump(proxy), encoding="utf-8")

    with pytest.raises(ValueError, match="proxy.yaml"):
        _scan(tmp_path, _class(NGINX), _gateway())


# Istio: the labels of a patch


ISTIO_OWN = {"group": "", "kind": "ConfigMap", "name": "options"}


def _config_map(patch):
    return {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "options", "namespace": "shop"},
        "data": {"service": yaml.safe_dump(patch)},
    }


@pytest.mark.parametrize(
    "labels", ["shop", ["shop"], 5, {"team": 5}, {"team": ["shop"]}, {"team": True}]
)
def test_istio_patch_with_labels_that_are_none_establishes_nothing(tmp_path, labels):
    """The API server refuses them, and Istio then leaves the Service as it
    was."""
    patch = {"metadata": {"annotations": INTERNAL, "labels": labels}}
    graph = _scan(
        tmp_path, _class(ISTIO), _gateway(parameters=ISTIO_OWN), _config_map(patch)
    )

    assert _not_established(graph)


@pytest.mark.parametrize("named", [5, True, ["nlb"], {"name": "nlb"}])
def test_istio_patch_with_a_load_balancer_class_that_is_no_text(tmp_path, named):
    patch = {**_annotated(INTERNAL), "spec": {"loadBalancerClass": named}}
    graph = _scan(
        tmp_path, _class(ISTIO), _gateway(parameters=ISTIO_OWN), _config_map(patch)
    )

    assert _not_established(graph)


@pytest.mark.parametrize("labels", [{}, {"team": "shop"}, {"team": None}])
def test_istio_patch_with_labels_is_read(tmp_path, labels):
    patch = {"metadata": {"annotations": INTERNAL, "labels": labels}}
    graph = _scan(
        tmp_path, _class(ISTIO), _gateway(parameters=ISTIO_OWN), _config_map(patch)
    )

    assert _established(graph, _private(ISTIO))
