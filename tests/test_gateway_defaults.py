"""Routes that ask for default Gateways.

A Gateway with defaultScope claims the routes that set useDefaultGateways,
under the usual listener rules. The route asks to be published, so a scan
that holds no default Gateway cannot say that nothing serves it.
"""

import pytest
import yaml

from boundarydiff.parsers.k8s import parse_k8s_manifests

API = "gateway.networking.k8s.io/v1"
EXPOSURE_GAP = ("k8s.gateway_exposure_unknown", "edge")
NONE_IN_SCAN = "Route asks for default Gateways and the scan input holds none"
UNSET = object()
ALL = {"allowedRoutes": {"namespaces": {"from": "All"}}}


def _service():
    return {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "web", "namespace": "shop"},
        "spec": {"selector": {"app": "web"}, "ports": [{"port": 80}]},
    }


def _listener(name="http", port=80, **fields):
    return {"name": name, "port": port, "protocol": "HTTP", **fields}


def _gateway(
    *listeners, name="edge", namespace="shop", scope="All", class_name="nginx"
):
    spec = {
        "gatewayClassName": class_name,
        "listeners": list(listeners) or [_listener()],
    }
    if scope is not UNSET:
        spec["defaultScope"] = scope
    return {
        "apiVersion": API,
        "kind": "Gateway",
        "metadata": {"name": name, "namespace": namespace},
        "spec": spec,
    }


def _route(use="All", parents=UNSET, hostnames=("shop.example.com",)):
    spec = {"rules": [{"backendRefs": [{"name": "web", "port": 80}]}]}
    if use is not UNSET:
        spec["useDefaultGateways"] = use
    if parents is not UNSET:
        spec["parentRefs"] = parents
    if hostnames:
        spec["hostnames"] = list(hostnames)
    return {
        "apiVersion": API,
        "kind": "HTTPRoute",
        "metadata": {"name": "web", "namespace": "shop"},
        "spec": spec,
    }


def _scan(tmp_path, *docs, provider=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "app.yaml").write_text(
        yaml.safe_dump_all([_service(), *docs]), encoding="utf-8"
    )
    return parse_k8s_manifests(str(tmp_path), provider=provider)


def _gaps(graph):
    return sorted((gap.code, gap.resource) for gap in graph.coverage.gaps)


def _messages(graph):
    return sorted(gap.message for gap in graph.coverage.gaps)


def _edges(graph):
    return sorted((edge.from_node, edge.to_node, edge.reason) for edge in graph.edges)


def _reason(gateway):
    return f"HTTPRoute ingress path / (PathPrefix) to port 80; Gateway {gateway}"


SERVED = [
    ("endpoint:shop.example.com", "workload:shop:web", _reason("shop/edge class nginx"))
]


def test_default_gateway_serves_a_route_that_asks_for_one(tmp_path):
    graph = _scan(tmp_path, _gateway(), _route())

    assert _edges(graph) == SERVED
    assert _gaps(graph) == [EXPOSURE_GAP]


@pytest.mark.parametrize("use", [UNSET, None, "", "None"])
def test_route_that_asks_for_no_default_gateway_is_not_claimed(tmp_path, use):
    graph = _scan(tmp_path, _gateway(), _route(use))

    assert graph.edges == []
    assert graph.coverage.gaps == ()


@pytest.mark.parametrize("scope", [UNSET, None, "", "None", "all", "Namespace", 1])
def test_gateway_that_is_no_default_claims_nothing(tmp_path, scope):
    """The route names no parent, and it is the only Gateway in the scan."""
    graph = _scan(tmp_path, _gateway(scope=scope), _route())

    assert [edge.reason for edge in graph.edges] == [
        "HTTPRoute ingress path / (PathPrefix) to port 80; "
        "default Gateways absent from the scan"
    ]


def test_default_gateway_keeps_the_usual_listener_rules(tmp_path):
    """One in another namespace takes routes of its own namespace only. The
    scan holds a default Gateway, so the route is not served and is no gap."""
    graph = _scan(tmp_path, _gateway(namespace="infra"), _route())

    assert graph.edges == []
    assert graph.coverage.gaps == ()


def test_default_gateway_of_another_namespace_serves_what_it_allows(tmp_path):
    graph = _scan(tmp_path, _gateway(_listener(**ALL), namespace="infra"), _route())

    assert _edges(graph) == [
        (
            "endpoint:shop.example.com",
            "workload:shop:web",
            _reason("infra/edge class nginx"),
        )
    ]


def test_default_gateway_serves_the_hostnames_it_shares(tmp_path):
    graph = _scan(
        tmp_path,
        _gateway(_listener(hostname="*.example.com")),
        _route(hostnames=["shop.example.com", "shop.example.org"]),
    )

    assert _edges(graph) == SERVED


def test_every_default_gateway_serves_the_route(tmp_path):
    graph = _scan(
        tmp_path,
        _gateway(name="b"),
        _gateway(name="a"),
        _gateway(_listener(**ALL), name="c", namespace="infra"),
        _gateway(name="d", scope="None"),
        _route(),
    )

    assert [edge.reason for edge in graph.edges] == [
        _reason("infra/c class nginx"),
        _reason("shop/a class nginx"),
        _reason("shop/b class nginx"),
    ]


def test_default_gateway_that_the_route_also_names_serves_it_once(tmp_path):
    graph = _scan(tmp_path, _gateway(), _route(parents=[{"name": "edge"}]))

    assert _edges(graph) == SERVED
    assert _gaps(graph) == [EXPOSURE_GAP]


def test_default_gateway_is_asked_of_all_its_listeners(tmp_path):
    """The route names a listener that does not take it. As a default, the
    Gateway is asked of every listener."""
    gateway = _gateway(
        _listener("other", 8080, hostname="other.example.com"), _listener("http")
    )
    parents = [{"name": "edge", "sectionName": "other"}]

    assert _edges(_scan(tmp_path / "a", gateway, _route(parents=parents))) == SERVED
    assert _scan(tmp_path / "b", gateway, _route("None", parents)).edges == []


def test_route_is_served_by_its_parents_and_by_default_gateways(tmp_path):
    graph = _scan(
        tmp_path,
        _gateway(name="named", scope=UNSET),
        _gateway(name="default"),
        _route(parents=[{"name": "named"}]),
    )

    assert [edge.reason for edge in graph.edges] == [
        _reason("shop/named class nginx"),
        _reason("shop/default class nginx"),
    ]


def test_default_gateway_has_its_own_exposure(tmp_path):
    graph = _scan(
        tmp_path, _gateway(class_name="gke-l7-rilb"), _route(), provider="gke"
    )

    (edge,) = graph.edges
    assert edge.exposure.state.value == "private"
    assert graph.coverage.gaps == ()


def test_listener_set_of_a_default_gateway_is_not_asked(tmp_path):
    """A route reaches the listeners of a set only by naming the set."""
    gateway = _gateway(_listener(hostname="own.example.com"))
    gateway["spec"]["allowedListeners"] = {"namespaces": {"from": "Same"}}
    listener_set = {
        "apiVersion": API,
        "kind": "ListenerSet",
        "metadata": {"name": "extra", "namespace": "shop"},
        "spec": {"parentRef": {"name": "edge"}, "listeners": [_listener("app", 81)]},
    }

    graph = _scan(tmp_path, gateway, listener_set, _route())

    assert graph.edges == []


# No default Gateway in the scan


@pytest.mark.parametrize(
    ("hostnames", "endpoints"),
    [
        (
            ("shop.example.com", "admin.example.com"),
            ["endpoint:admin.example.com", "endpoint:shop.example.com"],
        ),
        ((), ["endpoint:*"]),
    ],
)
def test_scan_without_a_default_gateway_cannot_reject_the_route(
    tmp_path, hostnames, endpoints
):
    """Default Gateways are often kept in another repository."""
    graph = _scan(tmp_path, _route(hostnames=hostnames))

    assert sorted(edge.from_node for edge in graph.edges) == endpoints
    for edge in graph.edges:
        assert edge.to_node == "workload:shop:web"
        assert edge.reason == (
            "HTTPRoute ingress path / (PathPrefix) to port 80; "
            "default Gateways absent from the scan"
        )
        assert (edge.exposure.state.value, edge.exposure.basis) == (
            "unknown",
            NONE_IN_SCAN,
        )
    assert _gaps(graph) == [("k8s.route_gateway_unresolved", "web")]
    assert _messages(graph) == [NONE_IN_SCAN]
    assert graph.coverage.status == "incomplete"


def test_route_without_a_default_gateway_is_still_served_by_its_parent(tmp_path):
    graph = _scan(tmp_path, _gateway(scope=UNSET), _route(parents=[{"name": "edge"}]))

    assert [edge.reason for edge in graph.edges] == [
        _reason("shop/edge class nginx"),
        "HTTPRoute ingress path / (PathPrefix) to port 80; "
        "default Gateways absent from the scan",
    ]
    assert _gaps(graph) == [EXPOSURE_GAP, ("k8s.route_gateway_unresolved", "web")]


def test_backend_that_is_not_confirmed_counts_without_a_default_gateway(tmp_path):
    route = _route()
    route["spec"]["rules"][0]["backendRefs"][0]["name"] = "absent"

    graph = _scan(tmp_path, route)

    assert _gaps(graph) == [
        ("k8s.route_gateway_unresolved", "web"),
        ("k8s.route_service_unresolved", "web"),
    ]


def test_backend_of_a_route_that_no_default_gateway_serves_is_no_gap(tmp_path):
    route = _route()
    route["spec"]["rules"][0]["backendRefs"][0]["name"] = "absent"

    graph = _scan(tmp_path, _gateway(namespace="infra"), route)

    assert graph.edges == []
    assert graph.coverage.gaps == ()


# A scope the API does not define


@pytest.mark.parametrize("use", ["Namespace", "all", 1, ["All"], {"scope": "All"}])
def test_unknown_scope_of_a_route_is_a_gap(tmp_path, use):
    graph = _scan(tmp_path, _gateway(), _route(use))

    assert graph.edges == []
    assert _gaps(graph) == [("k8s.route_parent_unmodeled", "web")]
    assert _messages(graph) == [
        "Route asks for default Gateways of a scope that is not evaluated"
    ]


def test_unknown_scope_leaves_the_parents_of_the_route(tmp_path):
    graph = _scan(
        tmp_path,
        _gateway(scope=UNSET),
        _route("Namespace", parents=[{"name": "edge"}]),
    )

    assert _edges(graph) == SERVED
    assert _gaps(graph) == [EXPOSURE_GAP, ("k8s.route_parent_unmodeled", "web")]


def test_invalid_listeners_of_a_default_gateway_name_its_manifest(tmp_path):
    gateway = _gateway()
    gateway["spec"]["listeners"] = "http"
    (tmp_path / "gateway.yaml").write_text(yaml.safe_dump(gateway), encoding="utf-8")
    (tmp_path / "route.yaml").write_text(
        yaml.safe_dump_all([_service(), _route()]), encoding="utf-8"
    )

    with pytest.raises(ValueError, match="gateway.yaml"):
        parse_k8s_manifests(str(tmp_path))
