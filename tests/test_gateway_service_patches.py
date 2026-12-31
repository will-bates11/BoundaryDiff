"""Patches of the Service of a Gateway, merged Gateways, and an EnvoyProxy
on both the GatewayClass and the Gateway.

A patch is applied only where the scan can say what the Service is
afterwards: its annotations and its load balancer class. A patch of anything
else establishes nothing, and so does one that the controller would drop.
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
    # another type gives a Service the API server takes is not known.
    {**_annotated(INTERNAL), "spec": {"type": "ClusterIP"}},
    {**_annotated(INTERNAL), "spec": {"type": "NodePort"}},
    {**_annotated(INTERNAL), "spec": {"type": "loadbalancer"}},
    {**_annotated(INTERNAL), "spec": {"type": None}},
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


@pytest.mark.parametrize("patch_type", ["StrategicMerge", "JSONMerge"])
def test_envoy_patch_of_the_type_the_service_has_changes_nothing(tmp_path, patch_type):
    internal = {**_annotated(INTERNAL), "spec": {"type": "LoadBalancer"}}
    facing = {"spec": {"type": "LoadBalancer"}}
    inside = {**_annotated(FACING), "spec": {"type": "ClusterIP"}}
    cases = [
        (_envoy_patch(internal, patch_type), _private(ENVOY)),
        (_envoy_patch(internal, patch_type, type="LoadBalancer"), _private(ENVOY)),
        (_envoy_patch(facing, patch_type), _public(ENVOY)),
        (_envoy_patch(inside, patch_type, type="ClusterIP"), _cluster_ip(ENVOY)),
    ]
    for number, (service, expected) in enumerate(cases):
        graph = _envoy(tmp_path / str(number), _envoy_proxy(service))

        assert _established(graph, expected)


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


@pytest.mark.parametrize("merge_type", ["replace", "", 1, True, ["Replace"]])
def test_envoy_proxy_of_the_gateway_with_a_merge_type_that_is_none(
    tmp_path, merge_type
):
    """No release defines what such a value does to the provider of the
    class."""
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


DEPLOYMENT = {
    "type": "Kubernetes",
    "kubernetes": {"envoyDeployment": {"replicas": 2}},
}
OTHER_INTERNAL = {AWS_INTERNAL: "true"}
BOTH_INTERNAL = {AWS_SCHEME: "internal", AWS_INTERNAL: "true"}
# The envoyService of the class, that of the Gateway, the annotations of the
# Gateway, and the exposure. Release 1.8 and later merge the EnvoyProxy of
# the Gateway into that of the class, and earlier ones take it alone.
MERGES_THAT_AGREE = [
    # The API server writes the default type into an envoyService, so that
    # of the Gateway outweighs the type of the class.
    ({"type": "ClusterIP"}, {"annotations": INTERNAL}, UNSET, _private(ENVOY)),
    ({"type": "NodePort"}, {}, UNSET, _public(ENVOY)),
    ({"type": "NodePort"}, {"type": "ClusterIP"}, UNSET, _cluster_ip(ENVOY)),
    ({"annotations": INTERNAL}, {"annotations": INTERNAL}, UNSET, _private(ENVOY)),
    ({"annotations": FACING}, {"annotations": INTERNAL}, UNSET, _private(ENVOY)),
    ({"annotations": INTERNAL}, {"annotations": FACING}, UNSET, _public(ENVOY)),
    # An annotation of the class that says nothing about the scheme.
    (
        {"annotations": {"team": "shop"}},
        {"annotations": INTERNAL},
        UNSET,
        _private(ENVOY),
    ),
    ({"annotations": {"team": "shop"}}, {}, UNSET, _public(ENVOY)),
    ({"annotations": {"team": "shop"}}, {}, INTERNAL, _private(ENVOY)),
    ({"annotations": INTERNAL}, {}, INTERNAL, _private(ENVOY)),
    (
        {"loadBalancerClass": "one"},
        {"loadBalancerClass": "other", "annotations": INTERNAL},
        UNSET,
        _private(ENVOY),
    ),
    # A declared scheme decides, whatever the load balancer class.
    ({"loadBalancerClass": "one"}, {"annotations": FACING}, UNSET, _public(ENVOY)),
    # A patch on one of the two.
    (
        _envoy_patch(_annotated(INTERNAL)),
        {"annotations": INTERNAL},
        UNSET,
        _private(ENVOY),
    ),
    (
        {"annotations": INTERNAL},
        _envoy_patch(_annotated(INTERNAL)),
        UNSET,
        _private(ENVOY),
    ),
    ({}, _envoy_patch(_annotated(INTERNAL)), UNSET, _private(ENVOY)),
    ({}, _envoy_patch(_annotated(FACING)), UNSET, _public(ENVOY)),
]
MERGES_THAT_DIFFER = [
    # What the class sets reaches the Service of the later releases alone.
    ({"annotations": INTERNAL}, {}, UNSET),
    ({"annotations": INTERNAL}, {"annotations": {"team": "shop"}}, UNSET),
    ({"annotations": OTHER_INTERNAL}, {"annotations": FACING}, UNSET),
    ({"annotations": {AWS_INTERNAL: "false"}}, {"annotations": INTERNAL}, UNSET),
    ({"annotations": FACING}, {}, INTERNAL),
    ({"loadBalancerClass": "one"}, {}, UNSET),
    (_envoy_patch(_annotated(INTERNAL)), {}, UNSET),
    (_envoy_patch(_annotated(OTHER_INTERNAL)), {"annotations": FACING}, UNSET),
    (_envoy_patch({"spec": {"externalIPs": ["203.0.113.7"]}}), {}, UNSET),
    # How two patches are merged is not read.
    (
        _envoy_patch(_annotated(INTERNAL)),
        _envoy_patch(_annotated(INTERNAL)),
        UNSET,
    ),
    (_envoy_patch({}), _envoy_patch(_annotated(INTERNAL)), UNSET),
    # A merge drops a null of a patch that the class has no part of, so the
    # patch no longer removes the annotation.
    (
        {},
        _envoy_patch(_annotated({**INTERNAL, AWS_INTERNAL: None})),
        {AWS_INTERNAL: "false"},
    ),
    ({}, _envoy_patch({"metadata": {"labels": {"team": None}}}), UNSET),
    ({}, _envoy_patch({"metadata": None}), UNSET),
]


@pytest.mark.parametrize("merge_type", ["StrategicMerge", "JSONMerge"])
@pytest.mark.parametrize(
    ("of_class", "of_gateway", "scheme", "expected"), MERGES_THAT_AGREE
)
def test_envoy_proxy_merge_that_gives_every_release_the_same_exposure(
    tmp_path, merge_type, of_class, of_gateway, scheme, expected
):
    graph = _envoy(
        tmp_path,
        _envoy_proxy(of_class),
        _envoy_proxy(of_gateway, "own", "shop", merge_type=merge_type),
        gateway=_gateway(scheme, parameters=ENVOY_OWN),
    )

    assert _established(graph, expected)


@pytest.mark.parametrize("merge_type", ["StrategicMerge", "JSONMerge"])
@pytest.mark.parametrize(("of_class", "of_gateway", "scheme"), MERGES_THAT_DIFFER)
def test_envoy_proxy_merge_that_depends_on_the_release_establishes_nothing(
    tmp_path, merge_type, of_class, of_gateway, scheme
):
    graph = _envoy(
        tmp_path,
        _envoy_proxy(of_class),
        _envoy_proxy(of_gateway, "own", "shop", merge_type=merge_type),
        gateway=_gateway(scheme, parameters=ENVOY_OWN),
    )

    assert _not_established(graph)


@pytest.mark.parametrize("merge_type", ["StrategicMerge", "JSONMerge"])
def test_envoy_proxy_merge_where_one_sets_no_service(tmp_path, merge_type):
    """An EnvoyProxy that sets no envoyService leaves that of the other in
    place, and one that sets no provider leaves the provider."""
    own = {"merge_type": merge_type}
    cases = [
        # That of the class sets a provider and no Service.
        (_envoy_proxy(provider=DEPLOYMENT), {"service": {}}, UNSET, _public(ENVOY)),
        (_envoy_proxy(provider=DEPLOYMENT), {}, UNSET, _public(ENVOY)),
        (_envoy_proxy(provider=DEPLOYMENT), {}, INTERNAL, _private(ENVOY)),
        (
            _envoy_proxy(provider=DEPLOYMENT),
            {"service": {"annotations": INTERNAL}},
            UNSET,
            _private(ENVOY),
        ),
        (
            _envoy_proxy(provider=DEPLOYMENT),
            {"provider": DEPLOYMENT},
            UNSET,
            _public(ENVOY),
        ),
        # That of the Gateway leaves the Service of the class in place.
        (_envoy_proxy({"annotations": INTERNAL}), {}, UNSET, UNKNOWN),
        (
            _envoy_proxy({"annotations": INTERNAL}),
            {"provider": DEPLOYMENT},
            UNSET,
            UNKNOWN,
        ),
        (_envoy_proxy({"type": "ClusterIP"}), {"provider": DEPLOYMENT}, UNSET, UNKNOWN),
        (_envoy_proxy({"type": "ClusterIP"}), {}, UNSET, UNKNOWN),
        (
            _envoy_proxy({"annotations": {"team": "shop"}}),
            {"provider": DEPLOYMENT},
            UNSET,
            _public(ENVOY),
        ),
        (_envoy_proxy({"annotations": INTERNAL}), {}, INTERNAL, _private(ENVOY)),
        # The provider is that of the Gateway.
        (
            _envoy_proxy(provider={"type": "Host"}),
            {"provider": DEPLOYMENT},
            UNSET,
            _public(ENVOY),
        ),
        # A provider of the Gateway that is not Kubernetes.
        (
            _envoy_proxy({"annotations": INTERNAL}),
            {"provider": {"type": "Host"}},
            INTERNAL,
            UNKNOWN,
        ),
        (
            _envoy_proxy(provider={"type": "Host"}),
            {"service": {}},
            UNSET,
            _public(ENVOY),
        ),
        (_envoy_proxy(provider={"type": "Host"}), {}, UNSET, UNKNOWN),
    ]
    for number, (of_class, of_gateway, scheme, expected) in enumerate(cases):
        graph = _envoy(
            tmp_path / str(number),
            of_class,
            _envoy_proxy(name="own", namespace="shop", **of_gateway, **own),
            gateway=_gateway(scheme, parameters=ENVOY_OWN),
        )

        assert _exposure(graph) == expected, number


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
        # Every annotation that tells the provider the scheme.
        {"annotations": BOTH_INTERNAL},
        {"annotations": BOTH_INTERNAL, "loadBalancerClass": "service.k8s.aws/nlb"},
        _envoy_patch(_annotated(BOTH_INTERNAL)),
        _envoy_patch(_annotated(BOTH_INTERNAL), annotations=BOTH_INTERNAL),
        _envoy_patch({"spec": {"type": "LoadBalancer"}}, annotations=BOTH_INTERNAL),
    ],
)
@pytest.mark.parametrize("scheme", [UNSET, INTERNAL, BOTH_INTERNAL])
def test_merged_gateways_on_another_service_establish_nothing(
    tmp_path, service, scheme
):
    """The one Service takes its annotations, and its addresses as external
    IPs, from whichever Gateway of the class the controller handles last, in
    the scan or not. No setting of the EnvoyProxy rules out an external IP."""
    proxy = _envoy_proxy(service, merge=True)
    graph = _envoy(tmp_path, proxy, gateway=_gateway(scheme))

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
        _entry(_annotated(INTERNAL), "JSONPatch"),
        _entry("add", "JSONPatch"),
        _entry(5, "JSONPatch"),
        _entry(True, "JSONPatch"),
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
    """The controller cannot apply it, and then applies no patch at all."""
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
        # An entry of the Gateway that holds a value takes the place of the
        # entry of the class at its position, and the list ends where that
        # of the Gateway ends.
        ({"patches": facing}, {"patches": internal}, _private(NGINX)),
        ({"patches": internal}, {"patches": facing}, _public(NGINX)),
        ({"patches": internal}, {"patches": internal}, _private(NGINX)),
        ({"patches": [*facing, *internal]}, {"patches": facing}, _public(NGINX)),
        ({"patches": [*internal, *facing]}, {"patches": internal}, _private(NGINX)),
        ({"patches": internal}, {"patches": [*facing, *internal]}, _private(NGINX)),
        ({"patches": internal}, {"patches": [*internal, *facing]}, _public(NGINX)),
        ({"patches": internal}, {"patches": [*facing, _entry()]}, _public(NGINX)),
        (
            {"patches": [_entry(), *internal]},
            {"patches": [_entry(), *facing]},
            _public(NGINX),
        ),
        # The type of an entry is that of the Gateway, which the API server
        # writes where it is left out.
        (
            {"patches": [_entry(_annotated(INTERNAL), "Merge")]},
            {"patches": facing},
            _public(NGINX),
        ),
        (
            {"patches": [_entry([_added(INTERNAL)], "JSONPatch")]},
            {"patches": internal},
            _private(NGINX),
        ),
        (
            {"patches": internal},
            {"patches": [_entry([_added(INTERNAL)], "JSONPatch")]},
            _private(NGINX),
        ),
        (
            {"patches": [_entry([_added(INTERNAL)], "JSONPatch")]},
            {"patches": [_entry(_annotated(INTERNAL), "JSONPatch")]},
            UNKNOWN,
        ),
        # An entry of the Gateway without a value is laid over the value of
        # the class with a type of its own.
        ({"patches": internal}, {"patches": [_entry()]}, UNKNOWN),
        ({"patches": internal}, {"patches": [_entry(None)]}, UNKNOWN),
        ({"patches": facing}, {"patches": [_entry(), *internal]}, UNKNOWN),
        ({"patches": [*facing, *facing]}, {"patches": [*internal, _entry()]}, UNKNOWN),
        (
            {"patches": internal},
            {"patches": [_entry(patch_type="Merge"), *internal]},
            UNKNOWN,
        ),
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


@pytest.mark.parametrize("patch_type", ["StrategicMerge", "Merge"])
def test_nginx_patch_of_the_type_the_service_has_changes_nothing(tmp_path, patch_type):
    internal = {**_annotated(INTERNAL), "spec": {"type": "LoadBalancer"}}
    facing = {"spec": {"type": "LoadBalancer"}}
    inside = {**_annotated(FACING), "spec": {"type": "ClusterIP"}}
    cases = [
        ({"patches": [_entry(internal, patch_type)]}, _private(NGINX)),
        (
            {"type": "LoadBalancer", "patches": [_entry(internal, patch_type)]},
            _private(NGINX),
        ),
        ({"patches": [_entry(facing, patch_type)]}, _public(NGINX)),
        (
            {"type": "ClusterIP", "patches": [_entry(inside, patch_type)]},
            _cluster_ip(NGINX),
        ),
    ]
    for number, (service, expected) in enumerate(cases):
        graph = _nginx(tmp_path / str(number), _nginx_proxy(service))

        assert _established(graph, expected)


@pytest.mark.parametrize("patch_type", ["StrategicMerge", "Merge"])
def test_nginx_patch_of_another_type_on_a_cluster_ip(tmp_path, patch_type):
    value = {"spec": {"type": "LoadBalancer"}}
    service = {"type": "ClusterIP", "patches": [_entry(value, patch_type)]}

    assert _not_established(_nginx(tmp_path, _nginx_proxy(service)))


# NGINX Gateway Fabric: a JSON patch


ANNOTATIONS = "/metadata/annotations"
SCHEME = ANNOTATIONS + "/service.beta.kubernetes.io~1aws-load-balancer-scheme"
CLASS = "/spec/loadBalancerClass"
TYPE = "/spec/type"
TEAM = {"team": "shop"}


def _op(op, path, value=UNSET):
    operation = {"op": op, "path": path}
    if value is not UNSET:
        operation["value"] = value
    return operation


def _added(annotations):
    return _op("add", ANNOTATIONS, annotations)


def _operations(*operations):
    return _entry(list(operations), "JSONPatch")


def _json(tmp_path, *operations, scheme=UNSET, service=None):
    """A scan of a Gateway whose NginxProxy holds one JSON patch."""
    service = {**(service or {}), "patches": [_operations(*operations)]}
    return _nginx(tmp_path, _nginx_proxy(service), gateway=_gateway(scheme))


def _state(state):
    return {"private": _private(NGINX), "public": _public(NGINX)}[state]


def test_nginx_json_patch_of_the_issue_is_private(tmp_path):
    operation = {"op": "add", "path": "/metadata/annotations", "value": INTERNAL}
    service = {"patches": [{"type": "JSONPatch", "value": [operation]}]}

    with_provider = _nginx(tmp_path / "a", _nginx_proxy(service))
    without = _nginx(tmp_path / "b", _nginx_proxy(service), provider=None)

    assert _established(with_provider, _private(NGINX))
    assert _not_established(without)


@pytest.mark.parametrize("scheme", [UNSET, {}, TEAM, FACING, INTERNAL])
def test_nginx_json_patch_that_adds_the_annotations(tmp_path, scheme):
    """Adding the whole object needs none to be there, and replaces one."""
    internal = _json(tmp_path / "a", _added(INTERNAL), scheme=scheme)
    facing = _json(tmp_path / "b", _added(FACING), scheme=scheme)
    other = _json(tmp_path / "c", _added(TEAM), scheme=scheme)
    empty = _json(tmp_path / "d", _added({}), scheme=scheme)

    assert _established(internal, _private(NGINX))
    assert _established(facing, _public(NGINX))
    assert _established(other, _public(NGINX))
    assert _established(empty, _public(NGINX))


# The annotations of the Gateway, the operations, and the exposure.
JSON_PATCHES = [
    # A key is added to an annotations object that is there.
    (TEAM, [_op("add", SCHEME, "internal")], "private"),
    (FACING, [_op("add", SCHEME, "internal")], "private"),
    (INTERNAL, [_op("add", SCHEME, "internet-facing")], "public"),
    (UNSET, [_added({}), _op("add", SCHEME, "internal")], "private"),
    (UNSET, [_added(TEAM), _op("add", SCHEME, "internal")], "private"),
    # A key that is there is replaced or removed.
    (FACING, [_op("replace", SCHEME, "internal")], "private"),
    (INTERNAL, [_op("replace", SCHEME, "internet-facing")], "public"),
    (INTERNAL, [_op("remove", SCHEME)], "public"),
    (INTERNAL, [_op("remove", SCHEME), _op("add", SCHEME, "internal")], "private"),
    (
        UNSET,
        [_added(FACING), _op("remove", SCHEME), _op("add", SCHEME, "internal")],
        "private",
    ),
    (UNSET, [_added(FACING), _op("replace", SCHEME, "internal")], "private"),
    # The whole object is replaced or removed where it is there.
    (TEAM, [_op("replace", ANNOTATIONS, INTERNAL)], "private"),
    (INTERNAL, [_op("replace", ANNOTATIONS, TEAM)], "public"),
    (INTERNAL, [_op("replace", ANNOTATIONS, {})], "public"),
    (INTERNAL, [_op("remove", ANNOTATIONS)], "public"),
    (INTERNAL, [_op("remove", ANNOTATIONS), _added(INTERNAL)], "private"),
    (UNSET, [_added(INTERNAL), _op("remove", ANNOTATIONS)], "public"),
    (UNSET, [_added({}), _op("replace", ANNOTATIONS, INTERNAL)], "private"),
    (UNSET, [_added({}), _op("remove", ANNOTATIONS), _added(INTERNAL)], "private"),
    # Operations run in order.
    (UNSET, [_added(INTERNAL), _added(FACING)], "public"),
    (UNSET, [_added(FACING), _added(INTERNAL)], "private"),
    (UNSET, [], "public"),
    (INTERNAL, [], "private"),
    # A member that the operation does not read.
    (UNSET, [{**_added(INTERNAL), "from": "/spec"}], "private"),
    (INTERNAL, [{**_op("remove", SCHEME), "value": "internal"}], "public"),
]
JSON_PATCHES_THAT_FAIL = [
    # No annotations object to add a key to, to replace, or to remove.
    (UNSET, [_op("add", SCHEME, "internal")]),
    ({}, [_op("add", SCHEME, "internal")]),
    (UNSET, [_op("replace", ANNOTATIONS, INTERNAL)]),
    (UNSET, [_op("remove", ANNOTATIONS)]),
    (INTERNAL, [_op("remove", ANNOTATIONS), _op("add", SCHEME, "internal")]),
    (INTERNAL, [_op("remove", ANNOTATIONS), _op("remove", ANNOTATIONS)]),
    (INTERNAL, [_op("remove", ANNOTATIONS), _op("replace", ANNOTATIONS, INTERNAL)]),
    # No such key to replace or to remove.
    (TEAM, [_op("replace", SCHEME, "internal")]),
    (TEAM, [_op("remove", SCHEME)]),
    (INTERNAL, [_op("remove", SCHEME), _op("remove", SCHEME)]),
    (INTERNAL, [_op("remove", SCHEME), _op("replace", SCHEME, "internal")]),
    (INTERNAL, [_added(TEAM), _op("replace", SCHEME, "internal")]),
    (INTERNAL, [_added(TEAM), _op("remove", SCHEME)]),
]


@pytest.mark.parametrize(("scheme", "operations", "state"), JSON_PATCHES)
def test_nginx_json_patch_of_the_annotations(tmp_path, scheme, operations, state):
    graph = _json(tmp_path, *operations, scheme=scheme)

    assert _established(graph, _state(state))


@pytest.mark.parametrize(("scheme", "operations"), JSON_PATCHES_THAT_FAIL)
def test_nginx_json_patch_that_fails_establishes_nothing(tmp_path, scheme, operations):
    """The controller then applies no patch at all, which is another Service
    than the one the manifest asks for."""
    assert _not_established(_json(tmp_path, *operations, scheme=scheme))


JSON_OPERATIONS_NOT_EVALUATED = [
    # Operations that read the Service.
    _op("test", SCHEME, "internal"),
    _op("test", ANNOTATIONS, INTERNAL),
    _op("test", "/metadata/annotations/team", "shop"),
    {"op": "move", "from": "/metadata/annotations/team", "path": SCHEME},
    {"op": "copy", "from": "/metadata/annotations/team", "path": SCHEME},
    # No operation of a JSON patch.
    _op("Add", ANNOTATIONS, INTERNAL),
    _op("merge", ANNOTATIONS, INTERNAL),
    _op("", ANNOTATIONS, INTERNAL),
    _op(None, ANNOTATIONS, INTERNAL),
    _op(5, ANNOTATIONS, INTERNAL),
    _op(["add"], ANNOTATIONS, INTERNAL),
    {"path": ANNOTATIONS, "value": INTERNAL},
    {"op": "add", "value": INTERNAL},
    _op("add", None, INTERNAL),
    _op("add", 5, INTERNAL),
    _op("add", [ANNOTATIONS], INTERNAL),
    "add",
    None,
    5,
    [_added(INTERNAL)],
    # Another part of the Service.
    _op("add", "/metadata/labels/team", "shop"),
    _op("add", "/metadata/labels", TEAM),
    _op("replace", "/metadata/name", "other"),
    _op("add", "/metadata/namespace", "other"),
    _op("add", "/metadata", {"annotations": INTERNAL}),
    _op("add", "/spec/externalIPs", ["203.0.113.7"]),
    _op("add", "/spec/externalIPs/-", "203.0.113.7"),
    _op("replace", "/spec/ports/0/port", 8080),
    _op("add", "/spec/externalTrafficPolicy", "Local"),
    _op("add", "/spec/loadBalancerSourceRanges", ["0.0.0.0/0"]),
    _op("replace", "/spec", {"type": "ClusterIP"}),
    _op("add", "/status", {}),
    _op("add", "", {}),
    _op("add", "/", "internal"),
    # A path that names no key of the annotations.
    _op("add", ANNOTATIONS + "/", "internal"),
    _op("add", SCHEME + "/", "internal"),
    _op("add", SCHEME + "/x", "internal"),
    _op("add", ANNOTATIONS + "/a/b", "internal"),
    _op("add", "metadata/annotations", INTERNAL),
    _op("add", "/Metadata/annotations", INTERNAL),
    _op("add", "//metadata/annotations", INTERNAL),
    _op("add", "/metadata//annotations", INTERNAL),
    _op("add", ANNOTATIONS + " ", INTERNAL),
    _op("add", "/metadata/annotationsx", INTERNAL),
    _op("add", CLASS + "/", "other"),
    _op("add", CLASS + "x", "other"),
    _op("add", TYPE + "/", "LoadBalancer"),
    # A value that no annotation holds.
    _op("add", SCHEME),
    _op("add", SCHEME, None),
    _op("add", SCHEME, 5),
    _op("add", SCHEME, True),
    _op("add", SCHEME, ["internal"]),
    _op("add", SCHEME, {"scheme": "internal"}),
    _op("replace", "/metadata/annotations/team"),
    _op("replace", "/metadata/annotations/team", None),
    _op("replace", "/metadata/annotations/team", 5),
    _op("add", ANNOTATIONS),
    _op("add", ANNOTATIONS, None),
    _op("add", ANNOTATIONS, "internal"),
    _op("add", ANNOTATIONS, [INTERNAL]),
    _op("add", ANNOTATIONS, {AWS_SCHEME: 5}),
    _op("add", ANNOTATIONS, {AWS_SCHEME: None}),
    _op("add", ANNOTATIONS, {AWS_SCHEME: "internal", "team": True}),
    _op("replace", ANNOTATIONS),
    _op("replace", ANNOTATIONS, None),
    _op("replace", ANNOTATIONS, [INTERNAL]),
    # Another type, or none.
    _op("add", TYPE, "ClusterIP"),
    _op("replace", TYPE, "NodePort"),
    _op("replace", TYPE, "loadbalancer"),
    _op("replace", TYPE, None),
    _op("replace", TYPE),
    _op("remove", TYPE),
    # A load balancer class that is no text, or none to replace or remove.
    _op("add", CLASS, 5),
    _op("add", CLASS, None),
    _op("add", CLASS),
    _op("add", CLASS, ["other"]),
    _op("replace", CLASS, "other"),
    _op("remove", CLASS),
]


@pytest.mark.parametrize("operation", JSON_OPERATIONS_NOT_EVALUATED)
def test_nginx_json_patch_operation_that_is_not_evaluated(tmp_path, operation):
    """One operation that fails drops every patch, and one on another part
    of the Service can decide where it is reached from. So it establishes
    nothing, whatever the operations beside it do."""
    before = _json(tmp_path / "a", operation, _added(INTERNAL), scheme=TEAM)
    after = _json(tmp_path / "b", _added(INTERNAL), operation, scheme=TEAM)
    facing = _json(tmp_path / "c", operation, _added(FACING), scheme=TEAM)

    assert _not_established(before)
    assert _not_established(after)
    assert _not_established(facing)


@pytest.mark.parametrize("value", [_annotated(INTERNAL), "add", 5, True, {}, ""])
def test_nginx_json_patch_that_is_no_list_establishes_nothing(tmp_path, value):
    service = {"patches": [_entry(value, "JSONPatch")]}

    assert _not_established(_nginx(tmp_path, _nginx_proxy(service)))


@pytest.mark.parametrize(
    ("key", "path", "found"),
    [
        ("a/b", "/a~1b", True),
        ("a~b", "/a~0b", True),
        ("a~1b", "/a~01b", True),
        ("a~/b", "/a~0~1b", True),
        ("a~", "/a~0", True),
        ("~", "/~", True),
        ("a~2b", "/a~2b", True),
        ("a/b", "/a~01b", False),
        ("a~1b", "/a~1b", False),
        ("a~0b", "/a~0b", False),
        ("a/b", "/a/b", False),
        ("a/b", "/a%2Fb", False),
    ],
)
def test_nginx_json_patch_path_is_read_as_a_json_pointer(tmp_path, key, path, found):
    """~1 stands for a slash and ~0 for a tilde, read in one pass."""
    operations = [
        _op("replace", ANNOTATIONS + path, "other"),
        _op("add", SCHEME, "internal"),
    ]
    graph = _json(tmp_path, *operations, scheme={key: "x"})

    if found:
        assert _established(graph, _private(NGINX))
    else:
        assert _not_established(graph)


def test_nginx_json_patch_of_the_load_balancer_class(tmp_path):
    """A Service with a class and no annotation has a scheme that its
    controller decides, which is not established."""
    named = {"loadBalancerClass": "service.k8s.aws/nlb"}
    cases = [
        (named, [], UNKNOWN),
        (named, [_op("remove", CLASS)], _public(NGINX)),
        (named, [_op("replace", CLASS, "other")], UNKNOWN),
        (named, [_op("replace", CLASS, "other"), _op("remove", CLASS)], _public(NGINX)),
        (named, [_op("add", CLASS, "other"), _op("remove", CLASS)], _public(NGINX)),
        (named, [_op("remove", CLASS), _op("add", CLASS, "other")], UNKNOWN),
        ({}, [_op("add", CLASS, "other")], UNKNOWN),
        ({}, [_op("add", CLASS, "other"), _op("remove", CLASS)], _public(NGINX)),
        ({}, [_op("add", CLASS, "one"), _op("replace", CLASS, "other")], UNKNOWN),
        ({}, [_op("add", CLASS, "other"), _added(INTERNAL)], _private(NGINX)),
        # There is no class to replace or to remove.
        ({}, [_op("remove", CLASS), _added(INTERNAL)], UNKNOWN),
        ({}, [_op("replace", CLASS, "other"), _op("remove", CLASS)], UNKNOWN),
        (named, [_op("remove", CLASS), _op("remove", CLASS)], UNKNOWN),
        (
            named,
            [_op("remove", CLASS), _op("replace", CLASS, "x"), _op("remove", CLASS)],
            UNKNOWN,
        ),
        # A class that is no text.
        (named, [_op("add", CLASS, 5), _op("remove", CLASS)], UNKNOWN),
        (named, [_op("replace", CLASS, None), _op("remove", CLASS)], UNKNOWN),
        (named, [_op("replace", CLASS), _op("remove", CLASS)], UNKNOWN),
        (named, [_op("add", CLASS, ["other"]), _op("remove", CLASS)], UNKNOWN),
    ]
    for number, (service, operations, expected) in enumerate(cases):
        graph = _json(tmp_path / str(number), *operations, service=service)

        assert _exposure(graph) == expected, number


def test_nginx_json_patch_of_the_type_the_service_has_changes_nothing(tmp_path):
    inside = {"type": "ClusterIP"}
    cases = [
        ({}, [_op("add", TYPE, "LoadBalancer"), _added(INTERNAL)], _private(NGINX)),
        ({}, [_op("replace", TYPE, "LoadBalancer")], _public(NGINX)),
        (
            {"type": "LoadBalancer"},
            [_added(INTERNAL), _op("replace", TYPE, "LoadBalancer")],
            _private(NGINX),
        ),
        (inside, [_op("replace", TYPE, "ClusterIP")], _cluster_ip(NGINX)),
        (inside, [_op("add", TYPE, "ClusterIP"), _added(FACING)], _cluster_ip(NGINX)),
        (inside, [_op("replace", TYPE, "LoadBalancer"), _added(INTERNAL)], UNKNOWN),
        (inside, [_op("remove", TYPE)], UNKNOWN),
        ({}, [_op("replace", TYPE, "ClusterIP")], UNKNOWN),
    ]
    for number, (service, operations, expected) in enumerate(cases):
        graph = _json(tmp_path / str(number), *operations, service=service)

        assert _exposure(graph) == expected, number


def test_nginx_json_patch_among_other_patches(tmp_path):
    keyed = _operations(_op("add", SCHEME, "internal"))
    cases = [
        (
            UNSET,
            [
                _operations(_added(FACING)),
                _operations(_op("replace", SCHEME, "internal")),
            ],
            _private(NGINX),
        ),
        (UNSET, [_operations(_added(TEAM)), keyed], _private(NGINX)),
        (
            UNSET,
            [_entry(_annotated(INTERNAL)), _operations(_op("remove", SCHEME))],
            _public(NGINX),
        ),
        (
            UNSET,
            [
                _entry(_annotated(FACING), "Merge"),
                _operations(_op("replace", SCHEME, "internal")),
            ],
            _private(NGINX),
        ),
        (UNSET, [_entry(_annotated(TEAM)), keyed], _private(NGINX)),
        (
            UNSET,
            [_operations(_added(INTERNAL)), _entry(_annotated(FACING))],
            _public(NGINX),
        ),
        (
            UNSET,
            [_operations(_added(TEAM)), _entry(_annotated(INTERNAL))],
            _private(NGINX),
        ),
        (
            UNSET,
            [_operations(_added(INTERNAL)), _entry(None, "JSONPatch")],
            _private(NGINX),
        ),
        # A patch that leaves the annotations alone leaves their object.
        (TEAM, [_entry({"metadata": {"labels": TEAM}}), keyed], _private(NGINX)),
        (TEAM, [_entry({"spec": {}}), keyed], _private(NGINX)),
        (
            INTERNAL,
            [_operations(_op("remove", SCHEME)), _entry({"spec": {}}), keyed],
            _private(NGINX),
        ),
        (
            INTERNAL,
            [_operations(_op("remove", SCHEME)), _operations(), keyed],
            _private(NGINX),
        ),
        # One that takes the last annotation away, or adds none, may leave
        # an empty object or no object.
        (INTERNAL, [_entry(_annotated({AWS_SCHEME: None})), keyed], UNKNOWN),
        (UNSET, [_entry(_annotated({})), keyed], UNKNOWN),
        (UNSET, [_entry(_annotated({AWS_SCHEME: None}), "Merge"), keyed], UNKNOWN),
        (
            INTERNAL,
            [_operations(_op("remove", SCHEME)), _entry(_annotated({})), keyed],
            UNKNOWN,
        ),
        # A patch that is not evaluated beside a JSON patch.
        (
            UNSET,
            [_operations(_added(INTERNAL)), _entry({"spec": {"externalIPs": []}})],
            UNKNOWN,
        ),
        (
            UNSET,
            [_operations(_added(INTERNAL)), _operations(_op("remove", CLASS))],
            UNKNOWN,
        ),
    ]
    for number, (scheme, patches, expected) in enumerate(cases):
        graph = _nginx(
            tmp_path / str(number),
            _nginx_proxy({"patches": patches}),
            gateway=_gateway(scheme),
        )

        assert _exposure(graph) == expected, number


OWN_KEYS = [
    "app.kubernetes.io/name",
    "app.kubernetes.io/instance",
    "app.kubernetes.io/managed-by",
    "gateway.networking.k8s.io/gateway-name",
    "gateway.nginx.org/traffic-service",
    "gateway.nginx.org/metrics-service",
]


@pytest.mark.parametrize("key", OWN_KEYS)
def test_nginx_json_patch_does_not_count_on_an_annotation_the_controller_keeps(
    tmp_path, key
):
    """Later releases do not copy such an annotation of the Gateway to the
    Service, so whether the Service holds it is not known."""
    path = f"{ANNOTATIONS}/{key.replace('/', '~1')}"
    cases = [
        ({key: "x"}, [_op("add", SCHEME, "internal")], UNKNOWN),
        ({key: "x"}, [_op("remove", ANNOTATIONS), _added(INTERNAL)], UNKNOWN),
        ({key: "x"}, [_op("replace", ANNOTATIONS, INTERNAL)], UNKNOWN),
        ({key: "x"}, [_op("replace", path, "other"), _added(INTERNAL)], UNKNOWN),
        ({key: "x"}, [_op("remove", path), _added(INTERNAL)], UNKNOWN),
        (
            {key: "x", "team": "shop"},
            [_op("replace", path, "other"), _added(INTERNAL)],
            UNKNOWN,
        ),
        # Another annotation of the Gateway is copied by every release.
        ({key: "x", "team": "shop"}, [_op("add", SCHEME, "internal")], _private(NGINX)),
        ({key: "x"}, [_added(INTERNAL)], _private(NGINX)),
        ({key: "x"}, [_added(TEAM), _op("add", SCHEME, "internal")], _private(NGINX)),
    ]
    for number, (scheme, operations, expected) in enumerate(cases):
        graph = _json(tmp_path / str(number), *operations, scheme=scheme)

        assert _exposure(graph) == expected, number


@pytest.mark.parametrize("key", OWN_KEYS)
def test_nginx_merge_patch_beside_an_annotation_the_controller_keeps(tmp_path, key):
    service = {"patches": [_entry(_annotated(INTERNAL))]}
    graph = _nginx(tmp_path, _nginx_proxy(service), gateway=_gateway({key: "x"}))

    assert _established(graph, _private(NGINX))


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
