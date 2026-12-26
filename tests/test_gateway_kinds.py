"""The route kinds of the Gateway API besides HTTP and gRPC, and ListenerSet.

A TLSRoute, TCPRoute, or UDPRoute is served under the same listener rules as
an HTTPRoute. A ListenerSet adds listeners to a Gateway that allows it, and a
route reaches them only by naming the ListenerSet as its parent.
"""

import pytest
import yaml

from boundarydiff.model.boundary import NetworkRule, NodeType
from boundarydiff.parsers.k8s import parse_k8s_manifests

GROUP = "gateway.networking.k8s.io"
API = f"{GROUP}/v1"
EXPOSURE_GAP = ("k8s.gateway_exposure_unknown", "edge")
ABSENT = ("k8s.route_gateway_unresolved", "web")
UNRESOLVED = ("k8s.route_attachment_unresolved", "web")
UNSET = object()
SET_PARENT = {"group": GROUP, "kind": "ListenerSet", "name": "extra"}
ALL = {"namespaces": {"from": "All"}}
SAME = {"namespaces": {"from": "Same"}}


def _service(name="web", namespace="shop"):
    return {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {"ports": [{"port": 80}]},
    }


def _namespace(name, labels):
    return {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {"name": name, "labels": labels},
    }


def _listener(name="main", port=80, protocol="HTTP", hostname=None, **allowed):
    listener = {"name": name, "port": port, "protocol": protocol}
    if hostname is not None:
        listener["hostname"] = hostname
    if allowed:
        listener["allowedRoutes"] = allowed
    return listener


def _gateway(*listeners, namespace="shop", class_name="nginx", sets=UNSET):
    spec = {"gatewayClassName": class_name, "listeners": list(listeners)}
    if sets is not UNSET:
        spec["allowedListeners"] = sets
    return {
        "apiVersion": API,
        "kind": "Gateway",
        "metadata": {"name": "edge", "namespace": namespace},
        "spec": spec,
    }


def _listener_set(*listeners, namespace="shop", parent=UNSET, api=API):
    return {
        "apiVersion": api,
        "kind": "ListenerSet",
        "metadata": {"name": "extra", "namespace": namespace},
        "spec": {
            "parentRef": {"name": "edge"} if parent is UNSET else parent,
            "listeners": list(listeners) or [_listener("app")],
        },
    }


def _route(
    kind="HTTPRoute",
    namespace="shop",
    hostnames=(),
    parents=UNSET,
    backend=UNSET,
    api=API,
):
    spec = {
        "parentRefs": (
            [{"name": "edge", "namespace": "shop"}] if parents is UNSET else parents
        ),
        "rules": [
            {
                "backendRefs": [
                    {"name": "web", "port": 80} if backend is UNSET else backend
                ]
            }
        ],
    }
    if hostnames:
        spec["hostnames"] = list(hostnames)
    return {
        "apiVersion": api,
        "kind": kind,
        "metadata": {"name": "web", "namespace": namespace},
        "spec": spec,
    }


def _set_route(**fields):
    """A route whose only parent is the ListenerSet."""
    return _route(parents=[{**SET_PARENT, "namespace": "shop"}], **fields)


def _scan(tmp_path, *docs, provider=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "app.yaml").write_text(yaml.safe_dump_all(docs), encoding="utf-8")
    return parse_k8s_manifests(str(tmp_path), provider=provider)


def _gaps(graph):
    return sorted((gap.code, gap.resource) for gap in graph.coverage.gaps)


def _messages(graph):
    return sorted(gap.message for gap in graph.coverage.gaps)


def _edges(graph):
    return sorted((edge.from_node, edge.to_node, edge.reason) for edge in graph.edges)


def _hosts(graph):
    return sorted(
        node.id[len("endpoint:") :]
        for node in graph.nodes
        if node.type == NodeType.ENDPOINT
    )


def _served(graph):
    """Whether the one route of the scan is served."""
    assert bool(graph.edges) == bool(_hosts(graph))
    return bool(graph.edges)


# TLSRoute, TCPRoute, UDPRoute


def test_tls_route_is_an_endpoint_that_calls_its_backend(tmp_path):
    gateway = _gateway(_listener("tls", 443, "TLS", "shop.example.com"))
    route = _route("TLSRoute", hostnames=["shop.example.com"])

    graph = _scan(tmp_path, _service(), gateway, route)

    assert _edges(graph) == [
        (
            "endpoint:shop.example.com",
            "workload:shop:web",
            "TLSRoute ingress to port 80; Gateway shop/edge class nginx",
        )
    ]
    (edge,) = graph.edges
    assert edge.network_rule == NetworkRule.INGRESS
    assert edge.exposure.state.value == "unknown"
    assert _gaps(graph) == [EXPOSURE_GAP]


@pytest.mark.parametrize(
    ("kind", "protocol"), [("TCPRoute", "TCP"), ("UDPRoute", "UDP")]
)
def test_route_without_hostnames_serves_every_host_of_its_listener(
    tmp_path, kind, protocol
):
    gateway = _gateway(_listener("db", 5432, protocol))

    graph = _scan(tmp_path, _service(), gateway, _route(kind))

    assert _edges(graph) == [
        (
            "endpoint:*",
            "workload:shop:web",
            f"{kind} ingress to port 80; Gateway shop/edge class nginx",
        )
    ]
    assert _gaps(graph) == [EXPOSURE_GAP]


@pytest.mark.parametrize(
    ("kind", "protocol", "served"),
    [
        ("TLSRoute", "TLS", True),
        ("TLSRoute", "HTTP", False),
        ("TLSRoute", "HTTPS", False),
        ("TLSRoute", "TCP", False),
        ("TLSRoute", "UDP", False),
        ("TCPRoute", "TCP", True),
        # A TCPRoute forwards what a TLS listener terminates.
        ("TCPRoute", "TLS", True),
        ("TCPRoute", "HTTP", False),
        ("TCPRoute", "HTTPS", False),
        ("TCPRoute", "UDP", False),
        ("UDPRoute", "UDP", True),
        ("UDPRoute", "TCP", False),
        ("UDPRoute", "TLS", False),
        ("UDPRoute", "HTTP", False),
        ("UDPRoute", "HTTPS", False),
        # A protocol of an implementation, which the scan cannot rule out.
        ("TLSRoute", "example.com/quic", True),
        ("TCPRoute", "example.com/quic", True),
        ("UDPRoute", "example.com/quic", True),
    ],
)
def test_listener_protocol_decides_the_kinds_it_takes(tmp_path, kind, protocol, served):
    graph = _scan(
        tmp_path,
        _service(),
        _gateway(_listener(protocol=protocol)),
        _route(kind, hostnames=["shop.example.com"]),
    )

    assert _served(graph) is served
    assert _gaps(graph) == ([EXPOSURE_GAP] if served else [])


@pytest.mark.parametrize(
    ("protocol", "kinds", "kind", "served"),
    [
        ("HTTP", ["TCPRoute"], "TCPRoute", True),
        ("TLS", ["TLSRoute"], "TCPRoute", False),
        ("TLS", ["TCPRoute"], "TLSRoute", False),
        ("TCP", ["UDPRoute", "TCPRoute"], "UDPRoute", True),
    ],
)
def test_listed_kinds_outweigh_the_protocol(tmp_path, protocol, kinds, kind, served):
    listener = _listener(protocol=protocol, kinds=[{"kind": name} for name in kinds])

    graph = _scan(tmp_path, _service(), _gateway(listener), _route(kind))

    assert _served(graph) is served


@pytest.mark.parametrize(
    ("listener", "route", "hosts"),
    [
        (None, ["a.example.com"], ["a.example.com"]),
        ("*.example.com", ["a.example.com", "a.example.net"], ["a.example.com"]),
        ("a.example.com", ["*.example.com"], ["a.example.com"]),
        ("a.example.com", ["b.example.com"], []),
    ],
)
def test_tls_route_serves_the_hostnames_it_shares_with_its_listener(
    tmp_path, listener, route, hosts
):
    gateway = _gateway(_listener("tls", 443, "TLS", listener))

    graph = _scan(tmp_path, _service(), gateway, _route("TLSRoute", hostnames=route))

    assert _hosts(graph) == hosts
    assert _served(graph) is bool(hosts)


def test_tcp_route_takes_the_hostname_of_a_tls_listener(tmp_path):
    gateway = _gateway(_listener("tls", 443, "TLS", "db.example.com"))

    graph = _scan(tmp_path, _service(), gateway, _route("TCPRoute"))

    assert _hosts(graph) == ["db.example.com"]


@pytest.mark.parametrize("kind", ["TCPRoute", "UDPRoute"])
def test_hostnames_are_no_field_of_a_route_without_them(tmp_path, kind):
    """The API server drops the field, so it cannot keep the route off a listener."""
    gateway = _gateway(
        _listener("a", 443, "TLS", "db.example.com", kinds=[{"kind": kind}]),
        _listener("b", 5432, kinds=[{"kind": kind}]),
    )
    route = _route(kind, hostnames=["other.example.net"])

    graph = _scan(tmp_path, _service(), gateway, route)

    assert _hosts(graph) == ["*", "db.example.com"]


@pytest.mark.parametrize(
    ("allowed", "served"), [({}, False), (SAME, False), (ALL, True)]
)
@pytest.mark.parametrize("kind", ["TLSRoute", "TCPRoute", "UDPRoute"])
def test_listener_decides_the_namespaces_of_every_route_kind(
    tmp_path, kind, allowed, served
):
    listener = _listener(protocol="example.com/any", **allowed)
    route = _route(kind, namespace="team")

    graph = _scan(tmp_path, _service(namespace="team"), _gateway(listener), route)

    assert _served(graph) is served


@pytest.mark.parametrize(
    ("parent", "served"),
    [
        ({}, True),
        ({"sectionName": "cache"}, True),
        ({"sectionName": "missing"}, False),
        ({"port": 6379}, True),
        ({"port": 9999}, False),
        ({"sectionName": "db", "port": 6379}, False),
    ],
)
def test_tcp_route_attaches_to_the_listeners_it_names(tmp_path, parent, served):
    gateway = _gateway(_listener("db", 5432, "TCP"), _listener("cache", 6379, "TCP"))
    route = _route("TCPRoute", parents=[{"name": "edge", **parent}])

    graph = _scan(tmp_path, _service(), gateway, route)

    assert _served(graph) is served


@pytest.mark.parametrize(
    ("grant_kind", "gaps"),
    [
        ("TLSRoute", [EXPOSURE_GAP]),
        (
            "HTTPRoute",
            [EXPOSURE_GAP, ("k8s.route_reference_not_granted", "web")],
        ),
        (None, [EXPOSURE_GAP, ("k8s.route_reference_not_granted", "web")]),
    ],
)
def test_backend_in_another_namespace_needs_a_grant_for_the_route_kind(
    tmp_path, grant_kind, gaps
):
    docs = [
        _service(namespace="data"),
        _gateway(_listener("tls", 443, "TLS")),
        _route(
            "TLSRoute",
            hostnames=["shop.example.com"],
            backend={"name": "web", "namespace": "data", "port": 80},
        ),
    ]
    if grant_kind:
        docs.append(
            {
                "apiVersion": f"{GROUP}/v1beta1",
                "kind": "ReferenceGrant",
                "metadata": {"name": "routes", "namespace": "data"},
                "spec": {
                    "from": [{"group": GROUP, "kind": grant_kind, "namespace": "shop"}],
                    "to": [{"group": "", "kind": "Service"}],
                },
            }
        )

    graph = _scan(tmp_path, *docs)

    assert _gaps(graph) == gaps
    assert [edge.to_node for edge in graph.edges] == ["workload:data:web"]


def test_backend_absent_from_the_scan_is_a_gap_and_still_a_call(tmp_path):
    graph = _scan(tmp_path, _gateway(_listener("db", 5432, "TCP")), _route("TCPRoute"))

    assert [edge.to_node for edge in graph.edges] == ["workload:shop:web"]
    assert _gaps(graph) == [EXPOSURE_GAP, ("k8s.route_service_unresolved", "web")]


@pytest.mark.parametrize("kind", ["TLSRoute", "TCPRoute", "UDPRoute"])
def test_filters_are_no_field_of_a_rule_without_them(tmp_path, kind):
    """Only an HTTPRoute or GRPCRoute can mirror, so nothing reaches the mirror."""
    mirror = {
        "type": "RequestMirror",
        "requestMirror": {"backendRef": {"name": "mirror", "port": 80}},
    }
    route = _route(kind, backend={"name": "web", "port": 80, "filters": [mirror]})
    route["spec"]["rules"][0]["filters"] = [mirror]

    graph = _scan(
        tmp_path,
        _service(),
        _gateway(_listener(protocol="example.com/any")),
        route,
    )

    assert [edge.to_node for edge in graph.edges] == ["workload:shop:web"]
    assert _gaps(graph) == [EXPOSURE_GAP]


@pytest.mark.parametrize("kind", ["TLSRoute", "TCPRoute", "UDPRoute"])
@pytest.mark.parametrize("version", ["v1", "v1alpha2", "v1alpha3"])
def test_route_is_read_in_any_version_of_the_group(tmp_path, kind, version):
    route = _route(kind, api=f"{GROUP}/{version}")

    graph = _scan(
        tmp_path, _service(), _gateway(_listener(protocol="example.com/any")), route
    )

    assert _served(graph) is True


@pytest.mark.parametrize("kind", ["TLSRoute", "TCPRoute", "UDPRoute", "ListenerSet"])
def test_kind_of_another_group_is_a_gap_and_is_not_read(tmp_path, kind):
    doc = _route(kind, api="example.invalid/v1")

    graph = _scan(tmp_path, _service(), _gateway(_listener()), doc)

    assert graph.edges == []
    assert _messages(graph) == [
        f"Resource kind {kind} of example.invalid is not modeled"
    ]


def test_listener_set_of_the_experimental_channel_is_a_gap(tmp_path):
    doc = _listener_set(api="gateway.networking.x-k8s.io/v1alpha1")
    doc["kind"] = "XListenerSet"

    graph = _scan(tmp_path, doc)

    assert _messages(graph) == ["Resource kind XListenerSet is not modeled"]


@pytest.mark.parametrize("kind", ["TLSRoute", "TCPRoute", "UDPRoute"])
@pytest.mark.parametrize("field", ["rules", "parentRefs"])
def test_route_with_an_invalid_shape_names_the_manifest(tmp_path, kind, field):
    route = _route(kind)
    route["spec"][field] = "text"

    with pytest.raises(ValueError, match="app.yaml"):
        _scan(tmp_path, _service(), _gateway(_listener()), route)


# Default Gateways


@pytest.mark.parametrize("parents", [[], [{"name": "edge"}]])
def test_route_that_asks_for_default_gateways_is_a_gap(tmp_path, parents):
    """Which Gateways claim it is decided in the cluster, not by the route."""
    route = _route(parents=parents, hostnames=["shop.example.com"])
    route["spec"]["useDefaultGateways"] = "All"

    graph = _scan(tmp_path, _service(), _gateway(_listener()), route)

    assert _served(graph) is bool(parents)
    assert ("k8s.route_parent_unmodeled", "web") in _gaps(graph)
    assert "Route asks for default Gateways, which are not evaluated" in _messages(
        graph
    )


@pytest.mark.parametrize("scope", ["None", "", None])
def test_route_that_asks_for_no_default_gateway_is_no_gap(tmp_path, scope):
    route = _route(parents=[])
    route["spec"]["useDefaultGateways"] = scope

    graph = _scan(tmp_path, _service(), _gateway(_listener()), route)

    assert graph.edges == []
    assert graph.coverage.gaps == ()


# ListenerSet


def test_route_is_served_by_a_listener_set_that_its_gateway_allows(tmp_path):
    graph = _scan(
        tmp_path,
        _service(),
        _gateway(_listener(), sets=SAME),
        _listener_set(_listener("app", 8443, "HTTPS", "app.example.com")),
        _set_route(hostnames=["app.example.com"]),
    )

    assert _edges(graph) == [
        (
            "endpoint:app.example.com",
            "workload:shop:web",
            "HTTPRoute ingress path / (PathPrefix) to port 80; "
            "ListenerSet shop/extra of Gateway shop/edge class nginx",
        )
    ]
    assert _gaps(graph) == [EXPOSURE_GAP]
    assert graph.coverage.inputs == ("app.yaml",)


@pytest.mark.parametrize(
    "sets",
    [
        UNSET,
        None,
        {},
        {"namespaces": None},
        {"namespaces": {}},
        {"namespaces": {"from": None}},
        {"namespaces": {"from": "None"}},
    ],
)
def test_gateway_takes_no_listener_set_unless_it_says_so(tmp_path, sets):
    graph = _scan(
        tmp_path,
        _service(),
        _gateway(_listener(), sets=sets),
        _listener_set(),
        _set_route(),
    )

    assert [node.id for node in graph.nodes] == ["workload:shop:web"]
    assert graph.edges == []
    assert graph.coverage.gaps == ()


@pytest.mark.parametrize(
    ("sets", "namespace", "served"),
    [
        (SAME, "shop", True),
        (SAME, "team", False),
        (ALL, "team", True),
        ({"namespaces": {"from": "Selector"}}, "shop", False),
        ({"namespaces": {"from": "Selector", "selector": None}}, "shop", False),
        (
            {
                "namespaces": {
                    "from": "Selector",
                    "selector": {"matchLabels": {"sets": "yes"}},
                }
            },
            "team",
            True,
        ),
        (
            {
                "namespaces": {
                    "from": "Selector",
                    "selector": {"matchLabels": {"sets": "no"}},
                }
            },
            "team",
            False,
        ),
        (
            {
                "namespaces": {
                    "from": "Selector",
                    "selector": {
                        "matchLabels": {"kubernetes.io/metadata.name": "team"}
                    },
                }
            },
            "team",
            True,
        ),
    ],
)
def test_gateway_decides_the_namespaces_of_its_listener_sets(
    tmp_path, sets, namespace, served
):
    route = _route(
        namespace=namespace, parents=[{**SET_PARENT, "namespace": namespace}]
    )

    graph = _scan(
        tmp_path,
        _namespace("team", {"sets": "yes"}),
        _service(namespace=namespace),
        _gateway(_listener(), sets=sets),
        _listener_set(
            namespace=namespace, parent={"name": "edge", "namespace": "shop"}
        ),
        route,
    )

    assert _served(graph) is served
    assert _gaps(graph) == ([EXPOSURE_GAP] if served else [])


def test_listener_set_in_a_namespace_whose_labels_the_scan_lacks_is_a_gap(tmp_path):
    """The Namespace is not in the scan, so its labels cannot rule the set out."""
    sets = {
        "namespaces": {"from": "Selector", "selector": {"matchLabels": {"sets": "yes"}}}
    }

    graph = _scan(
        tmp_path,
        _service(),
        _gateway(_listener(), sets=sets),
        _listener_set(),
        _set_route(),
    )

    assert _served(graph) is True
    assert _gaps(graph) == [EXPOSURE_GAP, UNRESOLVED]
    assert (
        "Gateway selects the namespaces of its ListenerSets by label and the "
        "labels of the ListenerSet namespace are not in the scan input"
    ) in _messages(graph)


@pytest.mark.parametrize("value", ["Everywhere", "same", 1, ["All"]])
def test_unknown_listener_set_namespace_setting_is_rejected(tmp_path, value):
    gateway = _gateway(_listener(), sets={"namespaces": {"from": value}})

    with pytest.raises(ValueError, match="app.yaml"):
        _scan(tmp_path, _service(), gateway, _listener_set(), _set_route())


@pytest.mark.parametrize("sets", ["All", ["All"], {"namespaces": "All"}])
def test_invalid_allowed_listeners_are_rejected(tmp_path, sets):
    with pytest.raises(ValueError, match="app.yaml"):
        _scan(
            tmp_path,
            _service(),
            _gateway(_listener(), sets=sets),
            _listener_set(),
            _set_route(),
        )


@pytest.mark.parametrize("listeners", ["text", [["a"]], {"name": "a"}])
def test_invalid_listeners_of_a_listener_set_are_rejected(tmp_path, listeners):
    listener_set = _listener_set()
    listener_set["spec"]["listeners"] = listeners

    with pytest.raises(ValueError, match="app.yaml"):
        _scan(
            tmp_path,
            _service(),
            _gateway(_listener(), sets=ALL),
            listener_set,
            _set_route(),
        )


@pytest.mark.parametrize(
    ("parents", "hosts"),
    [
        ([{"name": "edge"}], ["own.example.com"]),
        ([SET_PARENT], ["set.example.com"]),
        ([{"name": "edge"}, SET_PARENT], ["own.example.com", "set.example.com"]),
        # A Gateway named like the set, and a set named like the Gateway,
        # are not in the scan and cannot reject the route.
        ([{"name": "extra"}], ["*"]),
        ([{**SET_PARENT, "name": "edge"}], ["*"]),
    ],
)
def test_route_reaches_only_the_listeners_of_the_parent_it_names(
    tmp_path, parents, hosts
):
    graph = _scan(
        tmp_path,
        _service(),
        _gateway(_listener(hostname="own.example.com"), sets=SAME),
        _listener_set(_listener("app", hostname="set.example.com")),
        _route(parents=parents),
    )

    assert _hosts(graph) == hosts


@pytest.mark.parametrize(("namespace", "served"), [("team", True), ("shop", False)])
def test_same_namespace_of_a_listener_set_is_its_own(tmp_path, namespace, served):
    route = _route(namespace=namespace, parents=[{**SET_PARENT, "namespace": "team"}])

    graph = _scan(
        tmp_path,
        _service(namespace=namespace),
        _gateway(_listener(), sets=ALL),
        _listener_set(namespace="team", parent={"name": "edge", "namespace": "shop"}),
        route,
    )

    assert _served(graph) is served


@pytest.mark.parametrize(
    ("parent", "hosts"),
    [
        ({}, ["a.example.com", "b.example.com"]),
        ({"sectionName": "b"}, ["b.example.com"]),
        ({"port": 80}, ["a.example.com"]),
        ({"sectionName": "missing"}, []),
        ({"sectionName": "main"}, []),
    ],
)
def test_route_attaches_to_the_listeners_of_the_set_it_names(tmp_path, parent, hosts):
    listener_set = _listener_set(
        _listener("a", 80, hostname="a.example.com"),
        _listener("b", 443, "HTTPS", "b.example.com"),
    )

    graph = _scan(
        tmp_path,
        _service(),
        _gateway(_listener("main", hostname="own.example.com"), sets=SAME),
        listener_set,
        _route(parents=[{**SET_PARENT, **parent}]),
    )

    assert _hosts(graph) == hosts


def test_listener_set_is_looked_up_in_the_namespace_of_the_parent(tmp_path):
    graph = _scan(
        tmp_path,
        _service(),
        _gateway(_listener(), sets=ALL),
        _listener_set(
            _listener("app", **ALL),
            namespace="team",
            parent={"name": "edge", "namespace": "shop"},
        ),
        _route(parents=[{**SET_PARENT, "namespace": "team"}]),
    )

    (edge,) = graph.edges
    assert edge.reason.endswith(
        "ListenerSet team/extra of Gateway shop/edge class nginx"
    )


def test_gateway_of_a_listener_set_is_in_its_namespace_unless_it_says_otherwise(
    tmp_path,
):
    """The set is in team and names no namespace, so its Gateway is not the one in shop."""
    graph = _scan(
        tmp_path,
        _service(namespace="team"),
        _gateway(_listener(), sets=ALL),
        _listener_set(namespace="team"),
        _route(namespace="team", parents=[SET_PARENT]),
    )

    assert _gaps(graph) == [ABSENT]
    (edge,) = graph.edges
    assert edge.reason.endswith(
        "ListenerSet team/extra of Gateway team/edge absent from the scan"
    )


def test_listener_set_absent_from_the_scan_is_a_gap_and_still_a_call(tmp_path):
    graph = _scan(
        tmp_path,
        _service(),
        _gateway(_listener(), sets=ALL),
        _set_route(hostnames=["app.example.com"]),
    )

    assert _edges(graph) == [
        (
            "endpoint:app.example.com",
            "workload:shop:web",
            "HTTPRoute ingress path / (PathPrefix) to port 80; "
            "ListenerSet shop/extra absent from the scan",
        )
    ]
    assert _gaps(graph) == [ABSENT]
    assert _messages(graph) == [
        "Route parent ListenerSet is absent from the scan input"
    ]
    (edge,) = graph.edges
    assert (edge.exposure.state.value, edge.exposure.basis) == (
        "unknown",
        "Route parent ListenerSet is absent from the scan input",
    )


def test_listener_set_absent_from_the_scan_serves_every_host(tmp_path):
    graph = _scan(tmp_path, _service(), _set_route())

    assert _hosts(graph) == ["*"]


def test_listener_set_whose_gateway_is_absent_is_a_gap_and_still_a_call(tmp_path):
    graph = _scan(
        tmp_path,
        _service(),
        _listener_set(_listener("app", hostname="app.example.com")),
        _set_route(),
    )

    assert _edges(graph) == [
        (
            "endpoint:app.example.com",
            "workload:shop:web",
            "HTTPRoute ingress path / (PathPrefix) to port 80; "
            "ListenerSet shop/extra of Gateway shop/edge absent from the scan",
        )
    ]
    assert _gaps(graph) == [ABSENT]
    assert _messages(graph) == [
        "ListenerSet parent Gateway is absent from the scan input"
    ]
    (edge,) = graph.edges
    assert (edge.exposure.state.value, edge.exposure.basis) == (
        "unknown",
        "ListenerSet parent Gateway is absent from the scan input",
    )


def test_listener_set_whose_gateway_is_absent_still_decides_its_routes(tmp_path):
    graph = _scan(
        tmp_path,
        _service(namespace="team"),
        _listener_set(),
        _route(namespace="team", parents=[{**SET_PARENT, "namespace": "shop"}]),
    )

    assert graph.edges == []
    assert graph.coverage.gaps == ()


@pytest.mark.parametrize(
    "parent",
    [
        {"name": "edge", "kind": "Service", "group": ""},
        {"name": "edge", "kind": "Service"},
        {"name": "edge", "group": "example.invalid"},
        {"name": "edge", "kind": "ListenerSet"},
    ],
)
def test_listener_set_whose_parent_is_no_gateway_serves_nothing(tmp_path, parent):
    graph = _scan(
        tmp_path,
        _service(),
        _gateway(_listener(), sets=ALL),
        _listener_set(parent=parent),
        _set_route(),
    )

    assert graph.edges == []
    assert _gaps(graph) == [("k8s.route_parent_unmodeled", "web")]
    assert _messages(graph) == ["ListenerSet parent is not a Gateway"]


@pytest.mark.parametrize(
    "parent",
    [
        {"name": "edge", "kind": "Gateway", "group": GROUP},
        {"name": "edge", "kind": None, "group": None, "namespace": None},
    ],
)
def test_parent_of_a_listener_set_is_a_gateway_unless_it_says_otherwise(
    tmp_path, parent
):
    graph = _scan(
        tmp_path,
        _service(),
        _gateway(_listener(), sets=SAME),
        _listener_set(parent=parent),
        _set_route(),
    )

    assert _served(graph) is True


@pytest.mark.parametrize(
    "parent",
    [
        {"kind": "ListenerSet", "name": "extra", "group": "example.invalid"},
        {"kind": "ListenerSet", "name": "extra", "group": ""},
        {
            "kind": "XListenerSet",
            "name": "extra",
            "group": "gateway.networking.x-k8s.io",
        },
        {"kind": "XListenerSet", "name": "extra", "group": GROUP},
        {"kind": "XListenerSet", "name": "extra"},
    ],
)
def test_parent_that_is_no_listener_set_of_the_group_is_a_gap(tmp_path, parent):
    graph = _scan(
        tmp_path,
        _service(),
        _gateway(_listener(), sets=SAME),
        _listener_set(),
        _route(parents=[parent]),
    )

    assert graph.edges == []
    assert _gaps(graph) == [("k8s.route_parent_unmodeled", "web")]
    assert _messages(graph) == ["Route parent is not a Gateway"]


def test_listener_set_takes_the_exposure_of_its_gateway(tmp_path):
    graph = _scan(
        tmp_path,
        _service(),
        _gateway(_listener(), class_name="gke-l7-rilb", sets=SAME),
        _listener_set(),
        _set_route(),
        provider="gke",
    )

    (edge,) = graph.edges
    assert (edge.exposure.state.value, edge.exposure.basis) == (
        "private",
        "GKE Gateway class gke-l7-rilb",
    )
    assert graph.coverage.gaps == ()


def test_gateway_and_its_set_are_one_gap(tmp_path):
    graph = _scan(
        tmp_path,
        _service(),
        _gateway(_listener(), sets=SAME),
        _listener_set(),
        _route(parents=[{"name": "edge"}, SET_PARENT]),
    )

    assert len(graph.edges) == 2
    assert _gaps(graph) == [EXPOSURE_GAP]


def test_listener_set_that_no_route_names_adds_nothing(tmp_path):
    graph = _scan(tmp_path, _gateway(_listener(), sets=SAME), _listener_set())

    assert graph.nodes == [] and graph.edges == []
    assert graph.coverage.gaps == ()
    assert graph.coverage.inputs == ("app.yaml",)


def test_route_that_no_listener_of_the_set_allows_adds_nothing(tmp_path):
    route = _route(
        namespace="team",
        parents=[{**SET_PARENT, "namespace": "shop"}],
        backend={"name": "absent", "port": 80},
    )

    graph = _scan(tmp_path, _gateway(_listener(), sets=SAME), _listener_set(), route)

    assert graph.nodes == [] and graph.edges == []
    assert graph.coverage.gaps == ()


def test_listener_of_a_set_that_selects_unknown_namespaces_is_a_gap(tmp_path):
    selector = {
        "namespaces": {"from": "Selector", "selector": {"matchLabels": {"app": "yes"}}}
    }
    route = _route(namespace="team", parents=[{**SET_PARENT, "namespace": "shop"}])

    graph = _scan(
        tmp_path,
        _service(namespace="team"),
        _gateway(_listener(), sets=SAME),
        _listener_set(_listener("app", **selector)),
        route,
    )

    assert _served(graph) is True
    assert _gaps(graph) == [EXPOSURE_GAP, UNRESOLVED]
    assert (
        "Gateway listener selects namespaces by label and the labels of the "
        "route namespace are not in the scan input"
    ) in _messages(graph)


def test_tls_route_is_served_through_a_listener_set(tmp_path):
    graph = _scan(
        tmp_path,
        _service(),
        _gateway(_listener(), sets=SAME),
        _listener_set(_listener("tls", 443, "TLS", "*.example.com")),
        _set_route(kind="TLSRoute", hostnames=["db.example.com"]),
    )

    assert _edges(graph) == [
        (
            "endpoint:db.example.com",
            "workload:shop:web",
            "TLSRoute ingress to port 80; "
            "ListenerSet shop/extra of Gateway shop/edge class nginx",
        )
    ]


@pytest.mark.parametrize(
    ("holder", "change", "file"),
    [
        ("set", {"parentRef": "edge"}, "set.yaml"),
        ("set", {"parentRef": {"name": ["edge"]}}, "set.yaml"),
        ("set", {"parentRef": {"name": "edge", "namespace": ["shop"]}}, "set.yaml"),
        ("set", {"listeners": "app"}, "set.yaml"),
        (
            "set",
            {"listeners": [{"allowedRoutes": {"namespaces": {"from": "Some"}}}]},
            "set.yaml",
        ),
        ("gateway", {"allowedListeners": "All"}, "gateway.yaml"),
        (
            "gateway",
            {"allowedListeners": {"namespaces": {"from": "Some"}}},
            "gateway.yaml",
        ),
        ("gateway", {"addresses": "frontend"}, "gateway.yaml"),
    ],
)
def test_invalid_shape_names_the_manifest_that_holds_it(tmp_path, holder, change, file):
    """The route is read last, and the fault is not in it."""
    manifests = {
        "gateway": _gateway(_listener(), sets=ALL, class_name="azure-alb-internal"),
        "set": _listener_set(),
        "route": _set_route(),
        "service": _service(),
    }
    manifests[holder]["spec"].update(change)
    for name, doc in manifests.items():
        (tmp_path / f"{name}.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")

    with pytest.raises(ValueError, match=file):
        parse_k8s_manifests(str(tmp_path), provider="azure")


def test_undecided_listener_set_that_serves_nothing_leaves_no_gap(tmp_path):
    """Whether the Gateway takes the set does not matter when the set does
    not serve the route."""
    selector = {
        "namespaces": {"from": "Selector", "selector": {"matchLabels": {"sets": "yes"}}}
    }

    graph = _scan(
        tmp_path,
        _service(),
        _gateway(_listener(), sets=selector),
        _listener_set(_listener("app", protocol="TCP")),
        _set_route(),
    )

    assert graph.edges == []
    assert _gaps(graph) == []
