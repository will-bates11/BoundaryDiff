"""Ways into a cluster besides Ingress.

A Gateway API route is read like an Ingress rule: a hostname is an endpoint,
and a Service backend is a call to it. The exposure kinds of other projects
are not read, and the scan says that it holds one.
"""

import pytest
import yaml

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import EdgeType, ExposureState, NodeType
from boundarydiff.parsers.k8s import parse_k8s_manifests

GROUP = "gateway.networking.k8s.io"
API = f"{GROUP}/v1"
UNMODELED = "k8s.resource_kind_unmodeled"
EXPOSURE = ("k8s.gateway_exposure_unknown", "edge")
UNSET = object()
LISTENER = {"name": "http", "port": 80, "protocol": "HTTP"}
# Kinds of other projects that expose a Service, with a group that serves each.
BY_NAME = {
    "ApisixRoute": "apisix.apache.org/v2",
    "HTTPProxy": "projectcontour.io/v1",
    "IngressRoute": "traefik.io/v1alpha1",
    "IngressRouteTCP": "traefik.io/v1alpha1",
    "IngressRouteUDP": "traefik.io/v1alpha1",
    "MultiClusterIngress": "networking.gke.io/v1",
    "TCPMapping": "getambassador.io/v3alpha1",
    "TargetGroupBinding": "elbv2.k8s.aws/v1beta1",
    "TransportServer": "k8s.nginx.org/v1",
    "VirtualServer": "k8s.nginx.org/v1",
    "VirtualService": "networking.istio.io/v1",
}
# Kinds with a name too general to match in any group.
BY_GROUP = [
    ("Route", "route.openshift.io/v1"),
    ("Route", "serving.knative.dev/v1"),
    ("Mapping", "getambassador.io/v3alpha1"),
    ("Gateway", "networking.istio.io/v1"),
]


def _service(name="web", namespace="shop"):
    return {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {"selector": {"app": "web"}, "ports": [{"port": 80}]},
    }


def _gateway(name="edge", namespace="shop", listeners=UNSET, class_name="nginx"):
    spec = {}
    if class_name is not None:
        spec["gatewayClassName"] = class_name
    # A Gateway serves a route through a listener that allows it.
    spec["listeners"] = [LISTENER] if listeners is UNSET else listeners
    return {
        "apiVersion": API,
        "kind": "Gateway",
        "metadata": {"name": name, "namespace": namespace},
        "spec": spec,
    }


def _backend(name="web", port=80, **fields):
    return {"name": name, "port": port, **fields}


def _route(
    kind="HTTPRoute",
    name="web",
    namespace="shop",
    hostnames=("shop.example.com",),
    parents=UNSET,
    rules=UNSET,
    api=API,
):
    spec = {
        "parentRefs": [{"name": "edge"}] if parents is UNSET else parents,
        "rules": [{"backendRefs": [_backend()]}] if rules is UNSET else rules,
    }
    if hostnames is not None:
        spec["hostnames"] = list(hostnames)
    doc = {
        "kind": kind,
        "metadata": {"name": name, "namespace": namespace},
        "spec": spec,
    }
    return doc if api is None else {"apiVersion": api, **doc}


def _scan(tmp_path, *docs):
    (tmp_path / "app.yaml").write_text(yaml.safe_dump_all(docs), encoding="utf-8")
    return parse_k8s_manifests(str(tmp_path))


def _nodes(graph):
    """The nodes but those of the Gateways themselves."""
    own = ("endpoint:gateway:", "endpoint:listener_set:")
    return [node for node in graph.nodes if not node.id.startswith(own)]


def _node_ids(graph):
    return [node.id for node in _nodes(graph)]


def _gaps(graph):
    return sorted((gap.code, gap.resource) for gap in graph.coverage.gaps)


def _messages(graph):
    return sorted(gap.message for gap in graph.coverage.gaps)


def _edges(graph):
    return sorted((edge.from_node, edge.to_node, edge.reason) for edge in graph.edges)


def _endpoints(graph):
    return sorted(node.id for node in _nodes(graph) if node.type == NodeType.ENDPOINT)


# Exposure kinds of other projects.


@pytest.mark.parametrize(("kind", "api"), [*BY_NAME.items(), *BY_GROUP])
def test_exposure_kind_of_another_project_is_a_gap_that_names_its_group(
    tmp_path, kind, api
):
    doc = {"apiVersion": api, "kind": kind, "metadata": {"name": "web"}}

    graph = _scan(tmp_path, doc)

    group = api.split("/")[0]
    assert [(gap.code, gap.resource, gap.message) for gap in graph.coverage.gaps] == [
        (UNMODELED, "web", f"Resource kind {kind} of {group} is not modeled")
    ]
    assert _node_ids(graph) == [] and graph.edges == []
    assert graph.coverage.inputs == ("app.yaml",)


@pytest.mark.parametrize("kind", BY_NAME)
def test_exposure_kind_is_a_gap_in_any_group(tmp_path, kind):
    doc = {"apiVersion": "example.invalid/v1", "kind": kind, "metadata": {"name": "w"}}

    graph = _scan(tmp_path, doc)

    assert _messages(graph) == [
        f"Resource kind {kind} of example.invalid is not modeled"
    ]


@pytest.mark.parametrize("kind", BY_NAME)
def test_exposure_kind_without_a_version_is_a_gap_without_a_group(tmp_path, kind):
    graph = _scan(tmp_path, {"kind": kind, "metadata": {"name": "w"}})

    assert _messages(graph) == [f"Resource kind {kind} is not modeled"]


@pytest.mark.parametrize("kind", ["Route", "Mapping"])
@pytest.mark.parametrize("api", ["example.invalid/v1", "v1", None])
def test_general_name_is_an_exposure_kind_in_its_group_only(tmp_path, kind, api):
    doc = {"kind": kind, "metadata": {"name": "w"}}
    if api is not None:
        doc["apiVersion"] = api

    graph = _scan(tmp_path, doc)

    assert graph.coverage.gaps == ()
    assert graph.coverage.inputs == ()


def test_openshift_route_in_front_of_a_service_makes_the_scan_incomplete(tmp_path):
    route = {
        "apiVersion": "route.openshift.io/v1",
        "kind": "Route",
        "metadata": {"name": "web", "namespace": "shop"},
        "spec": {"host": "shop.example.com", "to": {"kind": "Service", "name": "web"}},
    }

    graph = _scan(tmp_path, _service(), route)

    assert _node_ids(graph) == ["workload:shop:web"]
    assert graph.edges == []
    assert _messages(graph) == [
        "Resource kind Route of route.openshift.io is not modeled"
    ]


def test_istio_gateway_is_not_a_gateway_api_gateway(tmp_path):
    gateway = _gateway()
    gateway["apiVersion"] = "networking.istio.io/v1"

    graph = _scan(tmp_path, _service(), gateway, _route())

    assert _gaps(graph) == [
        (UNMODELED, "edge"),
        ("k8s.route_gateway_unresolved", "web"),
    ]


@pytest.mark.parametrize(
    "kind", ["HTTPRoute", "GRPCRoute", "Gateway", "ReferenceGrant"]
)
def test_gateway_api_kind_of_another_group_is_not_read(tmp_path, kind):
    doc = _route(kind=kind, api="example.invalid/v1")

    graph = _scan(tmp_path, _service(), _gateway(), doc)

    assert graph.edges == []
    assert _messages(graph) == [
        f"Resource kind {kind} of example.invalid is not modeled"
    ]


# Routes.


@pytest.mark.parametrize(
    ("kind", "match"),
    [("HTTPRoute", "path / (PathPrefix)"), ("GRPCRoute", "method */*")],
)
def test_route_is_an_endpoint_that_calls_its_backend_service(tmp_path, kind, match):
    graph = _scan(tmp_path, _service(), _gateway(), _route(kind))

    assert {node.id: node.type for node in _nodes(graph)} == {
        "workload:shop:web": NodeType.WORKLOAD,
        "endpoint:shop.example.com": NodeType.ENDPOINT,
    }
    (edge,) = graph.edges
    assert (edge.from_node, edge.to_node, edge.type) == (
        "endpoint:shop.example.com",
        "workload:shop:web",
        EdgeType.CALLS,
    )
    assert (
        edge.reason
        == f"{kind} ingress {match} to port 80; Gateway shop/edge class nginx"
    )
    assert [(item.file, item.resource_name) for item in edge.evidence] == [
        ("app.yaml", "web")
    ]
    assert graph.coverage.inputs == ("app.yaml",)


def test_exposure_of_a_route_is_unknown_and_its_gateway_is_a_gap(tmp_path):
    graph = _scan(tmp_path, _service(), _gateway(), _route())

    (edge,) = graph.edges
    assert edge.exposure.state == ExposureState.UNKNOWN
    assert edge.exposure.basis == "Gateway class or address scope not established"
    assert [(gap.code, gap.resource, gap.message) for gap in graph.coverage.gaps] == [
        (*EXPOSURE, "Gateway class or address scope not established")
    ]


@pytest.mark.parametrize(
    ("kind", "api"),
    [
        ("HTTPRoute", f"{GROUP}/v1beta1"),
        ("HTTPRoute", None),
        ("GRPCRoute", f"{GROUP}/v1alpha2"),
        ("GRPCRoute", None),
    ],
)
def test_route_is_read_in_any_version_of_the_group(tmp_path, kind, api):
    graph = _scan(tmp_path, _service(), _gateway(), _route(kind, api=api))

    assert len(graph.edges) == 1
    assert _gaps(graph) == [EXPOSURE]


def test_gateway_is_read_in_any_version_of_the_group(tmp_path):
    gateway = _gateway()
    gateway["apiVersion"] = f"{GROUP}/v1beta1"

    graph = _scan(tmp_path, _service(), gateway, _route())

    assert _gaps(graph) == [EXPOSURE]


def test_each_hostname_is_an_endpoint_and_each_backend_a_call(tmp_path):
    route = _route(
        hostnames=("a.example.com", "b.example.com"),
        rules=[{"backendRefs": [_backend("web"), _backend("api", 8080)]}],
    )

    graph = _scan(tmp_path, _service("web"), _service("api"), _gateway(), route)

    suffix = "; Gateway shop/edge class nginx"
    assert _edges(graph) == [
        (
            f"endpoint:{host}",
            f"workload:shop:{name}",
            f"HTTPRoute ingress path / (PathPrefix) to port {port}{suffix}",
        )
        for host in ("a.example.com", "b.example.com")
        for name, port in (("api", 8080), ("web", 80))
    ]


def test_gateway_without_a_route_adds_nothing(tmp_path):
    graph = _scan(tmp_path, _service(), _gateway())

    assert _node_ids(graph) == ["workload:shop:web"]
    assert graph.coverage.gaps == ()
    assert graph.coverage.inputs == ("app.yaml",)


def test_gateway_with_two_routes_is_one_gap(tmp_path):
    graph = _scan(
        tmp_path,
        _service(),
        _gateway(),
        _route(name="a", hostnames=("a.example.com",)),
        _route(name="b", hostnames=("b.example.com",)),
    )

    assert _gaps(graph) == [EXPOSURE]
    assert _endpoints(graph) == ["endpoint:a.example.com", "endpoint:b.example.com"]


# Hostnames.


@pytest.mark.parametrize(
    ("listeners", "parent", "expected"),
    [
        ([{"name": "a", "hostname": "a.example.com"}], {}, ["a.example.com"]),
        (
            [
                {"name": "a", "hostname": "a.example.com"},
                {"name": "b", "hostname": "*.b.example.com"},
            ],
            {},
            ["*.b.example.com", "a.example.com"],
        ),
        (
            [{"name": "a", "hostname": "a.example.com"}, {"name": "b"}],
            {},
            ["*", "a.example.com"],
        ),
        (
            [
                {"name": "a", "hostname": "a.example.com"},
                {"name": "b", "hostname": "b.example.com"},
            ],
            {"sectionName": "b"},
            ["b.example.com"],
        ),
        (
            [{"name": "a", "hostname": "a.example.com"}],
            {"sectionName": "missing"},
            [],
        ),
        ([{"name": "a", "hostname": None}], {}, ["*"]),
        # A Gateway without a listener serves nothing.
        ([], {}, []),
        (None, {}, []),
        (UNSET, {}, ["*"]),
    ],
)
def test_route_without_hostnames_takes_those_of_its_listeners(
    tmp_path, listeners, parent, expected
):
    route = _route(hostnames=None, parents=[{"name": "edge", **parent}])

    graph = _scan(tmp_path, _service(), _gateway(listeners=listeners), route)

    assert _endpoints(graph) == [f"endpoint:{host}" for host in expected]


@pytest.mark.parametrize("hostnames", [(), None])
def test_route_without_hostnames_and_without_its_gateway_serves_every_host(
    tmp_path, hostnames
):
    graph = _scan(tmp_path, _service(), _route(hostnames=hostnames))

    assert _endpoints(graph) == ["endpoint:*"]


def test_hostname_that_no_listener_shares_is_not_served(tmp_path):
    gateway = _gateway(
        listeners=[
            {"name": "a", "hostname": "other.example.com"},
            {"name": "b", "hostname": "*.example.net"},
        ]
    )
    route = _route(hostnames=("shop.example.com", "shop.example.net"))

    graph = _scan(tmp_path, _service(), gateway, route)

    assert _endpoints(graph) == ["endpoint:shop.example.net"]


@pytest.mark.parametrize("host", ["public", "private", "a:b", "10.0.0.0/8:x"])
def test_hostname_that_is_a_reserved_endpoint_id_is_a_gap(tmp_path, host):
    graph = _scan(tmp_path, _service(), _gateway(), _route(hostnames=(host,)))

    assert ("k8s.node_id_collision", "web") in _gaps(graph)
    assert "Route hostname is merged with a reserved endpoint ID" in _messages(graph)


def test_ordinary_hostname_is_not_a_collision(tmp_path):
    graph = _scan(
        tmp_path, _service(), _gateway(), _route(hostnames=("*.example.com",))
    )

    assert _gaps(graph) == [EXPOSURE]
    assert _endpoints(graph) == ["endpoint:*.example.com"]


# Parents.


def test_route_whose_gateway_is_absent_is_a_gap_and_still_a_call(tmp_path):
    graph = _scan(tmp_path, _service(), _route())

    assert [(gap.code, gap.resource, gap.message) for gap in graph.coverage.gaps] == [
        (
            "k8s.route_gateway_unresolved",
            "web",
            "Route parent Gateway is absent from the scan input",
        )
    ]
    (edge,) = graph.edges
    assert edge.reason == (
        "HTTPRoute ingress path / (PathPrefix) to port 80; Gateway shop/edge absent from the scan"
    )
    assert edge.exposure.state == ExposureState.UNKNOWN
    assert edge.exposure.basis == "Route parent Gateway is absent from the scan input"


def test_gateway_is_looked_up_in_the_namespace_of_the_parent(tmp_path):
    route = _route(parents=[{"name": "edge", "namespace": "infra"}])

    graph = _scan(
        tmp_path,
        _service(),
        _gateway(
            namespace="infra",
            listeners=[{**LISTENER, "allowedRoutes": {"namespaces": {"from": "All"}}}],
        ),
        _gateway(class_name="other"),
        route,
    )

    (edge,) = graph.edges
    assert edge.reason.endswith("Gateway infra/edge class nginx")
    assert _gaps(graph) == [EXPOSURE]


def test_gateway_of_another_namespace_is_not_the_parent(tmp_path):
    graph = _scan(tmp_path, _service(), _gateway(namespace="infra"), _route())

    assert _gaps(graph) == [("k8s.route_gateway_unresolved", "web")]


@pytest.mark.parametrize(
    "parent",
    [
        {"name": "edge", "kind": "Gateway"},
        {"name": "edge", "group": GROUP},
        {"name": "edge", "group": GROUP, "kind": "Gateway"},
        {"name": "edge", "kind": None, "group": None, "namespace": None},
    ],
)
def test_parent_is_a_gateway_unless_it_says_otherwise(tmp_path, parent):
    graph = _scan(tmp_path, _service(), _gateway(), _route(parents=[parent]))

    assert len(graph.edges) == 1
    assert _gaps(graph) == [EXPOSURE]


@pytest.mark.parametrize(
    "parent",
    [
        {"name": "web", "kind": "Service", "group": ""},
        {"name": "edge", "kind": "Mesh"},
        {"name": "edge", "group": ""},
        {"name": "edge", "group": "example.invalid"},
        {"name": "edge", "group": "example.invalid", "kind": "Gateway"},
    ],
)
def test_parent_that_is_not_a_gateway_is_a_gap_and_adds_nothing(tmp_path, parent):
    graph = _scan(tmp_path, _service(), _gateway(), _route(parents=[parent]))

    assert graph.edges == []
    assert _endpoints(graph) == []
    assert [(gap.code, gap.resource, gap.message) for gap in graph.coverage.gaps] == [
        ("k8s.route_parent_unmodeled", "web", "Route parent is not a Gateway")
    ]


@pytest.mark.parametrize("parents", [[], None])
def test_route_without_a_parent_is_served_by_nothing(tmp_path, parents):
    graph = _scan(tmp_path, _service(), _gateway(), _route(parents=parents))

    assert graph.edges == []
    assert _endpoints(graph) == []
    assert graph.coverage.gaps == ()
    assert graph.coverage.inputs == ("app.yaml",)


def test_route_without_a_parent_is_not_checked_for_its_backends(tmp_path):
    rules = [{"backendRefs": [_backend("absent"), {"name": "b", "kind": "Bucket"}]}]

    graph = _scan(tmp_path, _gateway(), _route(parents=[], rules=rules))

    assert _node_ids(graph) == [] and graph.edges == []
    assert graph.coverage.gaps == ()


def test_route_with_two_gateways_is_a_call_through_each(tmp_path):
    route = _route(parents=[{"name": "edge"}, {"name": "inner"}])

    graph = _scan(
        tmp_path,
        _service(),
        _gateway(),
        _gateway("inner", class_name="internal"),
        route,
    )

    assert [reason for _, _, reason in _edges(graph)] == [
        "HTTPRoute ingress path / (PathPrefix) to port 80; Gateway shop/edge class nginx",
        "HTTPRoute ingress path / (PathPrefix) to port 80; Gateway shop/inner class internal",
    ]
    assert _gaps(graph) == [EXPOSURE, ("k8s.gateway_exposure_unknown", "inner")]


def test_parent_named_twice_is_one_call(tmp_path):
    route = _route(
        parents=[
            {"name": "edge"},
            {"name": "edge", "sectionName": "http"},
            {"name": "edge", "port": 80},
        ]
    )

    graph = _scan(tmp_path, _service(), _gateway(), route)

    assert len(graph.edges) == 1


def test_gateway_without_a_class_is_unspecified(tmp_path):
    graph = _scan(tmp_path, _service(), _gateway(class_name=None), _route())

    assert graph.edges[0].reason.endswith("Gateway shop/edge class unspecified")


# Rules and backends.


@pytest.mark.parametrize(
    ("matches", "text"),
    [
        (None, "path / (PathPrefix)"),
        ([], "path / (PathPrefix)"),
        ([{}], "path / (PathPrefix)"),
        ([{"headers": [{"name": "x", "value": "y"}]}], "path / (PathPrefix)"),
        ([{"path": {"value": "/api"}}], "path /api (PathPrefix)"),
        ([{"path": {"type": "Exact", "value": "/login"}}], "path /login (Exact)"),
        (
            [{"path": {"value": "/a"}}, {"path": {"type": "Exact", "value": "/b"}}],
            "path /a (PathPrefix), path /b (Exact)",
        ),
        (
            [{"path": {"value": "/a"}}, {"path": {"value": "/a"}}],
            "path /a (PathPrefix)",
        ),
    ],
)
def test_http_route_reason_names_the_paths_of_the_rule(tmp_path, matches, text):
    rule = {"backendRefs": [_backend()]}
    if matches is not None:
        rule["matches"] = matches

    graph = _scan(tmp_path, _service(), _gateway(), _route(rules=[rule]))

    assert graph.edges[0].reason == (
        f"HTTPRoute ingress {text} to port 80; Gateway shop/edge class nginx"
    )


@pytest.mark.parametrize(
    ("matches", "text"),
    [
        (None, "method */*"),
        ([{"method": {"service": "shop.Cart"}}], "method shop.Cart/*"),
        (
            [{"method": {"service": "shop.Cart", "method": "Add"}}],
            "method shop.Cart/Add",
        ),
        ([{"method": {"method": "Add"}}], "method */Add"),
        ([{"headers": []}], "method */*"),
    ],
)
def test_grpc_route_reason_names_the_methods_of_the_rule(tmp_path, matches, text):
    rule = {"backendRefs": [_backend()]}
    if matches is not None:
        rule["matches"] = matches

    graph = _scan(tmp_path, _service(), _gateway(), _route("GRPCRoute", rules=[rule]))

    assert graph.edges[0].reason == (
        f"GRPCRoute ingress {text} to port 80; Gateway shop/edge class nginx"
    )


@pytest.mark.parametrize(
    "rules", [[], None, [{}], [{"backendRefs": None}], [{"backendRefs": []}]]
)
def test_route_without_a_backend_is_an_endpoint_that_calls_nothing(tmp_path, rules):
    graph = _scan(tmp_path, _service(), _gateway(), _route(rules=rules))

    assert graph.edges == []
    assert _endpoints(graph) == ["endpoint:shop.example.com"]
    assert _gaps(graph) == [EXPOSURE]


@pytest.mark.parametrize(
    "backend",
    [
        {"name": "web", "kind": "Service"},
        {"name": "web", "group": ""},
        {"name": "web", "group": None, "kind": None, "namespace": None},
    ],
)
def test_backend_is_a_service_unless_it_says_otherwise(tmp_path, backend):
    route = _route(rules=[{"backendRefs": [{"port": 80, **backend}]}])

    graph = _scan(tmp_path, _service(), _gateway(), route)

    assert [edge.to_node for edge in graph.edges] == ["workload:shop:web"]
    assert _gaps(graph) == [EXPOSURE]


@pytest.mark.parametrize(
    "backend",
    [
        {"name": "bucket", "kind": "Bucket", "group": "example.invalid"},
        {"name": "web", "kind": "ServiceImport", "group": "multicluster.x-k8s.io"},
        {"name": "web", "group": "example.invalid"},
        {"name": "web", "group": "core", "kind": "Service"},
        {"name": "web", "kind": "Pod"},
        {"port": 80},
        {"name": "", "port": 80},
        {"name": None, "port": 80},
    ],
)
def test_backend_that_is_not_a_service_is_a_gap_and_no_call(tmp_path, backend):
    route = _route(rules=[{"backendRefs": [backend]}])

    graph = _scan(tmp_path, _service(), _gateway(), route)

    assert graph.edges == []
    assert _gaps(graph) == [EXPOSURE, ("k8s.route_backend_unmodeled", "web")]
    assert "Route backend does not reference a Service" in _messages(graph)


def test_backend_service_absent_from_the_scan_is_a_gap_and_still_a_call(tmp_path):
    graph = _scan(tmp_path, _gateway(), _route())

    assert [edge.to_node for edge in graph.edges] == ["workload:shop:web"]
    assert _gaps(graph) == [EXPOSURE, ("k8s.route_service_unresolved", "web")]
    assert "Route backend Service is absent from the scan input" in _messages(graph)


def _grant(namespace="bank", kind="HTTPRoute", source="shop", to=UNSET, group=GROUP):
    return {
        "apiVersion": f"{GROUP}/v1beta1",
        "kind": "ReferenceGrant",
        "metadata": {"name": "routes", "namespace": namespace},
        "spec": {
            "from": [{"group": group, "kind": kind, "namespace": source}],
            "to": [{"group": "", "kind": "Service"}] if to is UNSET else to,
        },
    }


def _cross(kind="HTTPRoute"):
    return _route(kind, rules=[{"backendRefs": [_backend("ledger", namespace="bank")]}])


NOT_GRANTED = ("k8s.route_reference_not_granted", "web")


@pytest.mark.parametrize("kind", ["HTTPRoute", "GRPCRoute"])
def test_backend_in_another_namespace_needs_a_reference_grant(tmp_path, kind):
    graph = _scan(tmp_path, _service("ledger", "bank"), _gateway(), _cross(kind))

    assert [edge.to_node for edge in graph.edges] == ["workload:bank:ledger"]
    assert _gaps(graph) == [EXPOSURE, NOT_GRANTED]
    assert (
        "Route backend in another namespace has no ReferenceGrant in the scan input"
        in _messages(graph)
    )


@pytest.mark.parametrize("kind", ["HTTPRoute", "GRPCRoute"])
@pytest.mark.parametrize(
    "to",
    [
        UNSET,
        [{"group": "", "kind": "Service", "name": "ledger"}],
        [{"kind": "Service"}],
        [{"group": "", "kind": "Service", "name": ""}],
        [{"group": "", "kind": "Secret"}, {"group": "", "kind": "Service"}],
    ],
)
def test_reference_grant_in_the_namespace_of_the_backend_allows_it(tmp_path, kind, to):
    graph = _scan(
        tmp_path,
        _service("ledger", "bank"),
        _gateway(),
        _cross(kind),
        _grant(kind=kind, to=to),
    )

    assert [edge.to_node for edge in graph.edges] == ["workload:bank:ledger"]
    assert _gaps(graph) == [EXPOSURE]


@pytest.mark.parametrize(
    "grant",
    [
        _grant(namespace="shop"),
        _grant(namespace="other"),
        _grant(kind="GRPCRoute"),
        _grant(kind="Gateway"),
        _grant(source="other"),
        _grant(group="example.invalid"),
        _grant(group=""),
        _grant(to=[{"group": "", "kind": "Service", "name": "other"}]),
        _grant(to=[{"group": "", "kind": "Secret"}]),
        _grant(to=[{"group": "example.invalid", "kind": "Service"}]),
        _grant(to=[]),
        _grant(to=None),
    ],
)
def test_reference_grant_that_does_not_cover_the_reference_allows_nothing(
    tmp_path, grant
):
    graph = _scan(tmp_path, _service("ledger", "bank"), _gateway(), _cross(), grant)

    assert _gaps(graph) == [EXPOSURE, NOT_GRANTED]


def test_backend_in_the_namespace_of_the_route_needs_no_grant(tmp_path):
    route = _route(rules=[{"backendRefs": [_backend(namespace="shop")]}])

    graph = _scan(tmp_path, _service(), _gateway(), route)

    assert _gaps(graph) == [EXPOSURE]


def test_reference_grant_alone_adds_nothing(tmp_path):
    graph = _scan(tmp_path, _grant())

    assert _node_ids(graph) == [] and graph.coverage.gaps == ()
    assert graph.coverage.inputs == ("app.yaml",)


MIRROR = {
    "type": "RequestMirror",
    "requestMirror": {"backendRef": _backend("shadow", 81)},
}


@pytest.mark.parametrize(
    "rule",
    [
        {"filters": [MIRROR], "backendRefs": [_backend()]},
        {"backendRefs": [{**_backend(), "filters": [MIRROR]}]},
    ],
)
def test_mirrored_traffic_is_a_call_to_the_mirror(tmp_path, rule):
    graph = _scan(
        tmp_path, _service(), _service("shadow"), _gateway(), _route(rules=[rule])
    )

    suffix = "; Gateway shop/edge class nginx"
    assert _edges(graph) == [
        (
            "endpoint:shop.example.com",
            "workload:shop:shadow",
            f"HTTPRoute ingress path / (PathPrefix) mirrored to port 81{suffix}",
        ),
        (
            "endpoint:shop.example.com",
            "workload:shop:web",
            f"HTTPRoute ingress path / (PathPrefix) to port 80{suffix}",
        ),
    ]
    assert _gaps(graph) == [EXPOSURE]


def test_filter_without_a_backend_adds_nothing(tmp_path):
    filters = [
        {"type": "RequestRedirect", "requestRedirect": {"scheme": "https"}},
        {"type": "RequestMirror"},
        {"type": "RequestMirror", "requestMirror": None},
    ]

    graph = _scan(
        tmp_path, _service(), _gateway(), _route(rules=[{"filters": filters}])
    )

    assert graph.edges == []
    assert _gaps(graph) == [EXPOSURE]


def test_mirror_in_another_namespace_needs_a_reference_grant(tmp_path):
    mirror = {"requestMirror": {"backendRef": _backend("ledger", namespace="bank")}}
    route = _route(rules=[{"filters": [mirror], "backendRefs": [_backend()]}])

    graph = _scan(tmp_path, _service(), _service("ledger", "bank"), _gateway(), route)

    assert _gaps(graph) == [EXPOSURE, NOT_GRANTED]


# Other Gateway API kinds and shapes.


def test_gateway_declared_twice_is_a_collision(tmp_path):
    (tmp_path / "a.yaml").write_text(yaml.safe_dump(_gateway()), encoding="utf-8")
    (tmp_path / "b.yaml").write_text(yaml.safe_dump(_gateway()), encoding="utf-8")

    graph = parse_k8s_manifests(str(tmp_path))

    assert sorted(
        (gap.code, gap.file, gap.resource) for gap in graph.coverage.gaps
    ) == [
        ("k8s.node_id_collision", "a.yaml", "Gateway shop/edge"),
        ("k8s.node_id_collision", "b.yaml", "Gateway shop/edge"),
    ]


@pytest.mark.parametrize(
    "spec",
    [
        {"parentRefs": "edge"},
        {"parentRefs": ["edge"]},
        {"parentRefs": [{"name": "edge"}], "rules": "all"},
        {"parentRefs": [{"name": "edge"}], "rules": ["all"]},
        {"parentRefs": [{"name": "edge"}], "rules": [{"backendRefs": "web"}]},
        {"parentRefs": [{"name": "edge"}], "rules": [{"backendRefs": ["web"]}]},
        {"parentRefs": [{"name": "edge"}], "rules": [{"matches": ["/"]}]},
        {"parentRefs": [{"name": "edge"}], "rules": [{"filters": ["mirror"]}]},
        {"parentRefs": [{"name": "edge"}], "hostnames": [{"a": 1}]},
        {"parentRefs": [{"name": "edge"}], "hostnames": "shop.example.com"},
    ],
)
def test_route_with_an_invalid_shape_names_the_manifest(tmp_path, spec):
    route = {
        "apiVersion": API,
        "kind": "HTTPRoute",
        "metadata": {"name": "web", "namespace": "shop"},
        "spec": spec,
    }

    with pytest.raises(ValueError, match=r"app\.yaml"):
        _scan(tmp_path, _service(), _gateway(), route)


@pytest.mark.parametrize("listeners", ["all", ["all"], {"name": "a"}])
def test_gateway_with_invalid_listeners_names_the_manifest(tmp_path, listeners):
    with pytest.raises(ValueError, match=r"app\.yaml"):
        _scan(
            tmp_path, _service(), _gateway(listeners=listeners), _route(hostnames=None)
        )


# Changes.


def _findings(tmp_path, base_docs, head_docs):
    graphs = []
    for side, docs in (("base", base_docs), ("head", head_docs)):
        (tmp_path / side).mkdir(parents=True)
        graphs.append(_scan(tmp_path / side, *docs))
    diff = compute_diff(*graphs)
    risk = assess_diff_risk(diff, head_graph=graphs[1])
    return diff, sorted(
        (finding["score"], finding["severity"]) for finding in risk["findings"]
    )


def test_adding_a_route_adds_an_endpoint_and_a_call(tmp_path):
    base = [_service(), _gateway()]

    diff, findings = _findings(tmp_path / "route", base, [*base, _route()])

    assert [node.id for node in diff.added_nodes] == ["endpoint:shop.example.com"]
    assert [(edge.from_node, edge.to_node) for edge in diff.added_edges] == [
        ("endpoint:shop.example.com", "workload:shop:web")
    ]
    assert findings


def test_new_route_is_scored_like_a_new_ingress_rule(tmp_path):
    base = [_service()]
    ingress = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "Ingress",
        "metadata": {"name": "web", "namespace": "shop"},
        "spec": {
            "ingressClassName": "nginx",
            "rules": [
                {
                    "host": "shop.example.com",
                    "http": {
                        "paths": [
                            {
                                "path": "/",
                                "pathType": "Prefix",
                                "backend": {
                                    "service": {"name": "web", "port": {"number": 80}}
                                },
                            }
                        ]
                    },
                }
            ],
        },
    }

    _, with_ingress = _findings(tmp_path / "ingress", base, [*base, ingress])
    _, with_route = _findings(tmp_path / "route", base, [*base, _gateway(), _route()])

    # The Gateway is a node of its own.
    assert with_route == [(3, "medium"), *with_ingress]


def test_moving_a_route_to_another_gateway_replaces_the_call(tmp_path):
    docs = [_service(), _gateway(), _gateway("inner", class_name="internal")]

    diff, _ = _findings(
        tmp_path,
        [*docs, _route()],
        [*docs, _route(parents=[{"name": "inner"}])],
    )

    assert [edge.reason.split("; ")[1] for edge in diff.removed_edges] == [
        "Gateway shop/edge class nginx"
    ]
    assert [edge.reason.split("; ")[1] for edge in diff.added_edges] == [
        "Gateway shop/inner class internal"
    ]
