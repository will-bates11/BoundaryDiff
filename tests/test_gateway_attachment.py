"""Which routes a Gateway serves, and where it can be reached from.

A route is served by the listeners of its Gateway that allow it: by its
namespace, its kind, and its hostnames. A route that no listener allows adds
nothing. Where a Gateway can be reached from is established only by a class
whose load balancer is documented, for the provider the scan is told of.
"""

import json

import pytest
import yaml
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import BoundaryGraph, NodeType
from boundarydiff.parsers.k8s import parse_k8s_manifests

GROUP = "gateway.networking.k8s.io"
API = f"{GROUP}/v1"
EXPOSURE_GAP = ("k8s.gateway_exposure_unknown", "edge")
UNRESOLVED = "k8s.route_attachment_unresolved"
UNSET = object()
INTERNAL = [
    "gke-l7-rilb",
    "gke-l7-rilb-mc",
    "gke-l7-cross-regional-internal-managed-mc",
]
EXTERNAL = [
    "gke-l7-global-external-managed",
    "gke-l7-global-external-managed-mc",
    "gke-l7-regional-external-managed",
    "gke-l7-regional-external-managed-mc",
    "gke-l7-gxlb",
    "gke-l7-gxlb-mc",
    "asm-l7-gxlb",
]
GKE_CONTROLLER = "networking.gke.io/gateway"
CALL = (
    "endpoint:shop.example.com",
    "workload:shop:web",
    "HTTPRoute ingress path / (PathPrefix) to port 80; Gateway shop/edge class nginx",
)


def _service(name="web", namespace="shop"):
    return {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {"selector": {"app": "web"}, "ports": [{"port": 80}]},
    }


def _namespace(name, labels=None):
    metadata = {"name": name}
    if labels is not None:
        metadata["labels"] = labels
    return {"apiVersion": "v1", "kind": "Namespace", "metadata": metadata}


def _listener(name="http", port=80, protocol="HTTP", hostname=None, **allowed):
    listener = {"name": name, "port": port, "protocol": protocol}
    if hostname is not None:
        listener["hostname"] = hostname
    if allowed:
        listener["allowedRoutes"] = allowed
    return listener


def _from(value, selector=UNSET):
    namespaces = {"from": value}
    if selector is not UNSET:
        namespaces["selector"] = selector
    return {"namespaces": namespaces}


def _gateway(*listeners, class_name="nginx", namespace="shop", spec=UNSET):
    if spec is UNSET:
        spec = {"listeners": list(listeners) or [_listener()]}
        if class_name is not None:
            spec["gatewayClassName"] = class_name
    return {
        "apiVersion": API,
        "kind": "Gateway",
        "metadata": {"name": "edge", "namespace": namespace},
        "spec": spec,
    }


def _route(
    kind="HTTPRoute",
    namespace="shop",
    hostnames=("shop.example.com",),
    parent=None,
    backend_namespace=None,
):
    backend = {"name": "web", "port": 80}
    if backend_namespace:
        backend["namespace"] = backend_namespace
    spec = {
        "parentRefs": [{"name": "edge", "namespace": "shop", **(parent or {})}],
        "rules": [{"backendRefs": [backend]}],
    }
    if hostnames:
        spec["hostnames"] = list(hostnames)
    return {
        "apiVersion": API,
        "kind": kind,
        "metadata": {"name": "web", "namespace": namespace},
        "spec": spec,
    }


def _class(name, controller=GKE_CONTROLLER, api=API):
    spec = {} if controller is None else {"controllerName": controller}
    return {
        "apiVersion": api,
        "kind": "GatewayClass",
        "metadata": {"name": name},
        "spec": spec,
    }


def _scan(tmp_path, *docs, provider=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "app.yaml").write_text(yaml.safe_dump_all(docs), encoding="utf-8")
    return parse_k8s_manifests(str(tmp_path), provider=provider)


def _nodes(graph):
    """The nodes but those of the Gateways themselves."""
    own = ("endpoint:gateway:", "endpoint:listener_set:")
    return [node for node in graph.nodes if not node.id.startswith(own)]


def _node_ids(graph):
    return [node.id for node in _nodes(graph)]


def _gaps(graph):
    return sorted((gap.code, gap.resource) for gap in graph.coverage.gaps)


def _edges(graph):
    return sorted((edge.from_node, edge.to_node, edge.reason) for edge in graph.edges)


def _endpoints(graph):
    return sorted(node.id for node in _nodes(graph) if node.type == NodeType.ENDPOINT)


def _hosts(graph):
    return [node[len("endpoint:") :] for node in _endpoints(graph)]


def _states(graph):
    return sorted(
        (edge.from_node, edge.exposure.state.value, edge.exposure.basis)
        for edge in graph.edges
    )


def _accepted(graph):
    """Whether the one route of the scan is served."""
    assert bool(graph.edges) == bool(_endpoints(graph))
    assert (EXPOSURE_GAP in _gaps(graph)) == bool(graph.edges)
    return bool(graph.edges)


def _team_route(**fields):
    """A route in another namespace than its Gateway, to a Service of its own."""
    return _route(namespace="team", **fields)


TEAM = _service(namespace="team")


# Namespaces


@pytest.mark.parametrize(
    "allowed",
    [{}, {"namespaces": {}}, {"namespaces": None}, _from("Same"), {"kinds": []}],
    ids=["unset", "empty", "null", "same", "kinds only"],
)
@pytest.mark.parametrize(("namespace", "served"), [("shop", True), ("team", False)])
def test_listener_takes_routes_of_its_own_namespace_by_default(
    tmp_path, allowed, namespace, served
):
    graph = _scan(
        tmp_path,
        _service(namespace=namespace),
        _gateway(_listener(**allowed)),
        _route(namespace=namespace),
    )

    assert _accepted(graph) is served


def test_route_that_no_listener_allows_adds_nothing(tmp_path):
    graph = _scan(tmp_path, TEAM, _gateway(), _team_route())

    assert _node_ids(graph) == ["workload:team:web"]
    assert graph.edges == []
    assert graph.coverage.gaps == ()
    assert graph.coverage.status == "complete"


def test_route_that_no_listener_allows_is_not_checked_for_its_backends(tmp_path):
    """Nothing reaches its backends, so what the scan lacks of them is no gap."""
    route = _team_route(backend_namespace="shop")
    route["spec"]["rules"][0]["backendRefs"] += [
        {"name": "absent", "port": 80},
        {"name": "b", "kind": "Bucket"},
    ]

    graph = _scan(tmp_path, _service(), _gateway(), route)

    assert _node_ids(graph) == ["workload:shop:web"]
    assert graph.edges == []
    assert graph.coverage.gaps == ()


def test_route_that_one_gateway_serves_is_checked_for_its_backends(tmp_path):
    other = _gateway(_listener(**_from("All")))
    other["metadata"] = {"name": "open", "namespace": "shop"}
    route = _team_route(backend_namespace="shop")
    route["spec"]["parentRefs"].append({"name": "open", "namespace": "shop"})

    graph = _scan(tmp_path, _service(), _gateway(), other, route)

    assert _gaps(graph) == [
        ("k8s.gateway_exposure_unknown", "open"),
        ("k8s.route_reference_not_granted", "web"),
    ]


def test_parent_that_is_not_a_gateway_is_a_gap_of_a_route_nothing_serves(tmp_path):
    route = _team_route()
    route["spec"]["parentRefs"].append({"name": "mesh", "kind": "Service", "group": ""})

    graph = _scan(tmp_path, TEAM, _gateway(), route)

    assert graph.edges == []
    assert _gaps(graph) == [("k8s.route_parent_unmodeled", "web")]


def test_listener_that_takes_all_namespaces_serves_a_route_of_another(tmp_path):
    graph = _scan(tmp_path, TEAM, _gateway(_listener(**_from("All"))), _team_route())

    assert _edges(graph) == [
        ("endpoint:shop.example.com", "workload:team:web", CALL[2])
    ]
    assert _gaps(graph) == [EXPOSURE_GAP]


def test_listener_that_takes_no_namespace_serves_nothing(tmp_path):
    graph = _scan(tmp_path, _service(), _gateway(_listener(**_from("None"))), _route())

    assert _accepted(graph) is False
    assert graph.coverage.gaps == ()


@pytest.mark.parametrize(
    ("selector", "labels", "served"),
    [
        ({"matchLabels": {"edge": "yes"}}, {"edge": "yes"}, True),
        ({"matchLabels": {"edge": "yes"}}, {"edge": "no"}, False),
        ({"matchLabels": {"edge": "yes"}}, {}, False),
        ({"matchLabels": {"edge": "yes"}}, None, False),
        ({}, {}, True),
        ({"matchLabels": {}}, {"edge": "no"}, True),
        (
            {"matchExpressions": [{"key": "edge", "operator": "Exists"}]},
            {"edge": "no"},
            True,
        ),
        (
            {"matchExpressions": [{"key": "edge", "operator": "DoesNotExist"}]},
            {"edge": "no"},
            False,
        ),
        (
            {"matchExpressions": [{"key": "tier", "operator": "In", "values": ["a"]}]},
            {"tier": "b"},
            False,
        ),
        ({"matchLabels": {"kubernetes.io/metadata.name": "team"}}, {}, True),
        ({"matchLabels": {"kubernetes.io/metadata.name": "shop"}}, {}, False),
    ],
)
def test_listener_selects_namespaces_by_their_labels(
    tmp_path, selector, labels, served
):
    graph = _scan(
        tmp_path,
        _namespace("team", labels),
        TEAM,
        _gateway(_listener(**_from("Selector", selector))),
        _team_route(),
    )

    assert _accepted(graph) is served
    assert UNRESOLVED not in dict(_gaps(graph))


def test_selector_takes_only_the_namespaces_it_matches(tmp_path):
    graph = _scan(
        tmp_path,
        _namespace("shop", {"edge": "no"}),
        _namespace("team", {"edge": "yes"}),
        _service(),
        _gateway(_listener(**_from("Selector", {"matchLabels": {"edge": "yes"}}))),
        _route(),
    )

    assert _accepted(graph) is False


@pytest.mark.parametrize("selector", [UNSET, None])
def test_selector_that_is_missing_selects_no_namespace(tmp_path, selector):
    graph = _scan(
        tmp_path,
        _namespace("team", {"edge": "yes"}),
        TEAM,
        _gateway(_listener(**_from("Selector", selector))),
        _team_route(),
    )

    assert _accepted(graph) is False


def test_namespace_whose_labels_the_scan_lacks_is_served_with_a_gap(tmp_path):
    """The Namespace is not in the scan, so its labels cannot rule the route out."""
    graph = _scan(
        tmp_path,
        TEAM,
        _gateway(_listener(**_from("Selector", {"matchLabels": {"edge": "yes"}}))),
        _team_route(),
    )

    assert _edges(graph) == [
        ("endpoint:shop.example.com", "workload:team:web", CALL[2])
    ]
    assert _gaps(graph) == [EXPOSURE_GAP, (UNRESOLVED, "web")]
    assert [gap.message for gap in graph.coverage.gaps if gap.code == UNRESOLVED] == [
        "Gateway listener selects namespaces by label and the labels of the "
        "route namespace are not in the scan input"
    ]


def test_name_label_is_known_without_the_namespace(tmp_path):
    selector = {"matchLabels": {"kubernetes.io/metadata.name": "team"}}

    graph = _scan(
        tmp_path,
        TEAM,
        _gateway(_listener(**_from("Selector", selector))),
        _team_route(),
    )

    assert _accepted(graph) is True
    assert _gaps(graph) == [EXPOSURE_GAP]


def test_name_label_is_the_name_whatever_the_manifest_says(tmp_path):
    """The API server sets the label, so a manifest cannot claim another name."""
    selector = {"matchLabels": {"kubernetes.io/metadata.name": "shop"}}

    graph = _scan(
        tmp_path,
        _namespace("team", {"kubernetes.io/metadata.name": "shop"}),
        TEAM,
        _gateway(_listener(**_from("Selector", selector))),
        _team_route(),
    )

    assert _accepted(graph) is False


def test_undecided_listener_that_shares_no_hostname_is_no_gap(tmp_path):
    selector = _from("Selector", {"matchLabels": {"edge": "yes"}})

    graph = _scan(
        tmp_path,
        TEAM,
        _gateway(_listener(hostname="other.example.net", **selector)),
        _team_route(),
    )

    assert graph.edges == []
    assert graph.coverage.gaps == ()


def test_undecided_listener_that_shares_no_hostname_is_no_gap_beside_another(
    tmp_path,
):
    """The route is served by the other listener alone, which is sure of it."""
    selector = _from("Selector", {"matchLabels": {"edge": "yes"}})
    gateway = _gateway(
        _listener("a", hostname="other.example.net", **selector),
        _listener("b", **_from("All")),
    )

    graph = _scan(tmp_path, TEAM, gateway, _team_route())

    assert _hosts(graph) == ["shop.example.com"]
    assert _gaps(graph) == [EXPOSURE_GAP]


def test_undecided_gateway_is_a_gap_beside_one_that_surely_serves(tmp_path):
    undecided = _gateway(
        _listener(**_from("Selector", {"matchLabels": {"edge": "yes"}}))
    )
    sure = _gateway(_listener(**_from("All")))
    sure["metadata"] = {"name": "open", "namespace": "shop"}
    route = _team_route()
    route["spec"]["parentRefs"].append({"name": "open", "namespace": "shop"})

    graph = _scan(tmp_path, TEAM, undecided, sure, route)

    assert _gaps(graph) == [
        ("k8s.gateway_exposure_unknown", "edge"),
        ("k8s.gateway_exposure_unknown", "open"),
        (UNRESOLVED, "web"),
    ]


def test_unresolved_selector_is_one_gap_for_a_route(tmp_path):
    selector = _from("Selector", {"matchLabels": {"edge": "yes"}})

    graph = _scan(
        tmp_path,
        TEAM,
        _gateway(_listener("a", **selector), _listener("b", **selector)),
        _team_route(),
    )

    assert _gaps(graph) == [EXPOSURE_GAP, (UNRESOLVED, "web")]


def test_listener_that_surely_takes_the_route_leaves_no_selector_gap(tmp_path):
    graph = _scan(
        tmp_path,
        _namespace("team", {"edge": "yes"}),
        TEAM,
        _gateway(
            _listener("a", **_from("Selector", {"matchLabels": {"edge": "yes"}})),
            _listener("b", **_from("Selector", {"matchLabels": {"edge": "other"}})),
        ),
        _team_route(),
    )

    assert _gaps(graph) == [EXPOSURE_GAP]


@pytest.mark.parametrize("value", ["Everywhere", "same", "", 1, ["All"]])
def test_unknown_namespace_setting_is_rejected(tmp_path, value):
    with pytest.raises(ValueError, match="app.yaml"):
        _scan(tmp_path, _service(), _gateway(_listener(**_from(value))), _route())


@pytest.mark.parametrize(
    "selector",
    [
        {"matchExpressions": [{"key": "edge", "operator": "Near", "values": ["a"]}]},
        {"matchExpressions": [{"key": "edge", "operator": "In"}]},
        {"matchExpressions": [{"operator": "Exists"}]},
        {"matchLabels": ["edge"]},
        "edge=yes",
    ],
)
def test_invalid_namespace_selector_is_rejected(tmp_path, selector):
    with pytest.raises(ValueError, match="app.yaml"):
        _scan(
            tmp_path,
            _namespace("team", {"edge": "yes"}),
            TEAM,
            _gateway(_listener(**_from("Selector", selector))),
            _team_route(),
        )


@pytest.mark.parametrize("allowed", ["All", ["All"], {"namespaces": "All"}])
def test_invalid_allowed_routes_are_rejected(tmp_path, allowed):
    listener = {
        "name": "http",
        "port": 80,
        "protocol": "HTTP",
        "allowedRoutes": allowed,
    }

    with pytest.raises(ValueError, match="app.yaml"):
        _scan(tmp_path, _service(), _gateway(listener), _route())


# Kinds


@pytest.mark.parametrize("kind", ["HTTPRoute", "GRPCRoute"])
@pytest.mark.parametrize(
    ("protocol", "served"),
    [
        ("HTTP", True),
        ("HTTPS", True),
        ("TLS", False),
        ("TCP", False),
        ("UDP", False),
        # A protocol of an implementation, which the scan cannot rule out.
        ("example.com/h3", True),
        ("http", True),
    ],
)
def test_listener_protocol_decides_the_kinds_it_takes(tmp_path, kind, protocol, served):
    graph = _scan(
        tmp_path, _service(), _gateway(_listener(protocol=protocol)), _route(kind)
    )

    assert _accepted(graph) is served


def test_listener_without_a_protocol_is_not_ruled_out(tmp_path):
    graph = _scan(tmp_path, _service(), _gateway({"name": "http"}), _route())

    assert _accepted(graph) is True


@pytest.mark.parametrize(
    ("kinds", "served"),
    [
        ([{"kind": "HTTPRoute"}], True),
        ([{"kind": "HTTPRoute", "group": GROUP}], True),
        ([{"kind": "GRPCRoute"}, {"kind": "HTTPRoute"}], True),
        ([{"kind": "GRPCRoute"}], False),
        ([{"kind": "TLSRoute"}], False),
        ([{"kind": "HTTPRoute", "group": "example.invalid"}], False),
        ([{"kind": "HTTPRoute", "group": ""}], False),
        ([{"kind": "httproute"}], False),
        ([], True),
        (None, True),
    ],
)
def test_listener_takes_the_kinds_it_lists(tmp_path, kinds, served):
    graph = _scan(tmp_path, _service(), _gateway(_listener(kinds=kinds)), _route())

    assert _accepted(graph) is served


def test_listed_kind_outweighs_the_protocol(tmp_path):
    listener = _listener(protocol="TCP", kinds=[{"kind": "HTTPRoute"}])

    graph = _scan(tmp_path, _service(), _gateway(listener), _route())

    assert _accepted(graph) is True


def test_kind_and_namespace_must_both_be_allowed(tmp_path):
    graph = _scan(
        tmp_path,
        TEAM,
        _gateway(
            _listener("a", kinds=[{"kind": "GRPCRoute"}], **_from("All")),
            _listener("b", kinds=[{"kind": "HTTPRoute"}]),
        ),
        _team_route(),
    )

    assert _accepted(graph) is False


# The listeners a route names


@pytest.mark.parametrize(
    ("parent", "hosts"),
    [
        ({}, ["a.example.com", "b.example.com", "c.example.com"]),
        ({"sectionName": "a"}, ["a.example.com"]),
        ({"sectionName": "b"}, ["b.example.com"]),
        ({"port": 443}, ["b.example.com", "c.example.com"]),
        ({"port": 80}, ["a.example.com"]),
        ({"sectionName": "c", "port": 443}, ["c.example.com"]),
        ({"sectionName": "a", "port": 443}, []),
        ({"sectionName": "missing"}, []),
        ({"port": 8443}, []),
        (
            {"sectionName": None, "port": None},
            ["a.example.com", "b.example.com", "c.example.com"],
        ),
    ],
)
def test_route_attaches_to_the_listeners_it_names(tmp_path, parent, hosts):
    gateway = _gateway(
        _listener("a", 80, hostname="a.example.com"),
        _listener("b", 443, "HTTPS", hostname="b.example.com"),
        _listener("c", 443, "HTTPS", hostname="c.example.com"),
    )

    graph = _scan(tmp_path, _service(), gateway, _route(hostnames=(), parent=parent))

    assert _hosts(graph) == hosts
    assert _accepted(graph) is bool(hosts)


def test_route_is_served_when_one_of_its_listeners_allows_it(tmp_path):
    gateway = _gateway(
        _listener("open", hostname="open.example.com", **_from("All")),
        _listener("closed", hostname="closed.example.com"),
    )

    graph = _scan(tmp_path, TEAM, gateway, _team_route(hostnames=()))

    assert _hosts(graph) == ["open.example.com"]


@pytest.mark.parametrize("spec", [{}, {"listeners": []}, {"listeners": None}])
def test_gateway_without_listeners_serves_nothing(tmp_path, spec):
    graph = _scan(tmp_path, _service(), _gateway(spec=spec), _route())

    assert _accepted(graph) is False
    assert graph.coverage.gaps == ()


def test_rejected_parent_does_not_hide_an_accepting_one(tmp_path):
    other = _gateway(_listener(**_from("All")))
    other["metadata"] = {"name": "open", "namespace": "shop"}
    route = _team_route()
    route["spec"]["parentRefs"].append({"name": "open", "namespace": "shop"})

    graph = _scan(tmp_path, TEAM, _gateway(), other, route)

    assert [reason.split("; ")[1] for _, _, reason in _edges(graph)] == [
        "Gateway shop/open class nginx"
    ]
    assert _gaps(graph) == [("k8s.gateway_exposure_unknown", "open")]


@pytest.mark.parametrize("api", [API, "gateway.networking.x-k8s.io/v1alpha1", None])
def test_listener_set_of_the_experimental_channel_is_a_gap(tmp_path, api):
    """It adds listeners to a Gateway, which the scan does not read."""
    doc = {"kind": "XListenerSet", "metadata": {"name": "extra"}}
    if api:
        doc["apiVersion"] = api

    graph = _scan(tmp_path, doc)

    assert [(gap.code, gap.resource, gap.message) for gap in graph.coverage.gaps] == [
        (
            "k8s.resource_kind_unmodeled",
            "extra",
            "Resource kind XListenerSet is not modeled",
        )
    ]


# Hostnames


@pytest.mark.parametrize(
    ("listener", "route", "hosts"),
    [
        (None, ["a.example.com"], ["a.example.com"]),
        (None, [], ["*"]),
        ("", ["a.example.com"], ["a.example.com"]),
        ("", [], ["*"]),
        ("a.example.com", [], ["a.example.com"]),
        ("*.example.com", [], ["*.example.com"]),
        ("a.example.com", ["a.example.com", "b.example.com"], ["a.example.com"]),
        ("a.example.com", ["b.example.com"], []),
        (
            "*.example.com",
            ["a.example.com", "x.y.example.com", "example.com", "a.example.net"],
            ["a.example.com", "x.y.example.com"],
        ),
        ("*.example.com", ["badexample.com"], []),
        ("*.example.com", ["a.badexample.com"], []),
        ("a.example.com", ["*.example.com"], ["a.example.com"]),
        ("x.y.example.com", ["*.example.com"], ["x.y.example.com"]),
        ("example.com", ["*.example.com"], []),
        ("a.badexample.com", ["*.example.com"], []),
        ("*.example.com", ["*.example.com"], ["*.example.com"]),
        ("*.example.com", ["*.a.example.com"], ["*.a.example.com"]),
        ("*.a.example.com", ["*.example.com"], ["*.a.example.com"]),
        ("*.example.com", ["*.example.net"], []),
        ("*.example.com", ["*.badexample.com"], []),
        ("*.badexample.com", ["*.example.com"], []),
        ("a.example.com", ["a.example.com", "*.example.com"], ["a.example.com"]),
    ],
)
def test_route_serves_the_hostnames_it_shares_with_its_listener(
    tmp_path, listener, route, hosts
):
    graph = _scan(
        tmp_path,
        _service(),
        _gateway(_listener(hostname=listener)),
        _route(hostnames=route),
    )

    assert _hosts(graph) == hosts
    assert _accepted(graph) is bool(hosts)


def test_route_without_a_shared_hostname_adds_nothing(tmp_path):
    graph = _scan(
        tmp_path,
        _service(),
        _gateway(_listener(hostname="*.example.net")),
        _route(),
    )

    assert _node_ids(graph) == ["workload:shop:web"]
    assert graph.edges == []
    assert graph.coverage.gaps == ()


def test_each_listener_narrows_the_hostnames_on_its_own(tmp_path):
    gateway = _gateway(
        _listener("a", hostname="*.example.com"),
        _listener("b", hostname="shop.example.net"),
        _listener("c", hostname="*.example.org"),
    )
    route = _route(hostnames=["shop.example.com", "*.example.net", "example.org"])

    graph = _scan(tmp_path, _service(), gateway, route)

    assert _hosts(graph) == ["shop.example.com", "shop.example.net"]


def test_hostname_shared_through_two_listeners_is_one_endpoint(tmp_path):
    gateway = _gateway(_listener("a"), _listener("b", 443, "HTTPS"))

    graph = _scan(tmp_path, _service(), gateway, _route())

    assert _edges(graph) == [CALL]


def test_hostname_of_a_listener_that_does_not_allow_the_route_is_not_used(tmp_path):
    gateway = _gateway(
        _listener("tcp", 5432, "TCP"),
        _listener("web", hostname="shop.example.com"),
        _listener("other", hostname="other.example.com", **_from("None")),
    )

    graph = _scan(tmp_path, _service(), gateway, _route(hostnames=()))

    assert _hosts(graph) == ["shop.example.com"]


# Exposure


@pytest.mark.parametrize(
    ("class_name", "state"),
    [
        *((name, "private") for name in INTERNAL),
        *((name, "public") for name in EXTERNAL),
    ],
)
def test_gke_class_establishes_exposure_for_a_gke_cluster(tmp_path, class_name, state):
    graph = _scan(
        tmp_path,
        _service(),
        _gateway(class_name=class_name),
        _route(),
        provider="gke",
    )

    assert _states(graph) == [
        ("endpoint:shop.example.com", state, f"GKE Gateway class {class_name}")
    ]
    assert graph.coverage.gaps == ()
    assert graph.coverage.status == "complete"


@pytest.mark.parametrize("provider", [None, "aws", "azure"])
@pytest.mark.parametrize("class_name", [INTERNAL[0], EXTERNAL[0]])
def test_gke_class_establishes_nothing_for_another_cluster(
    tmp_path, provider, class_name
):
    graph = _scan(
        tmp_path,
        _service(),
        _gateway(class_name=class_name),
        _route(),
        provider=provider,
    )

    assert _states(graph) == [
        (
            "endpoint:shop.example.com",
            "unknown",
            "Gateway class or address scope not established",
        )
    ]
    assert _gaps(graph) == [EXPOSURE_GAP]


@pytest.mark.parametrize(
    "class_name",
    [
        "nginx",
        None,
        "",
        "gke-td",
        "GKE-L7-RILB",
        "gke-l7-rilb ",
        "my-gke-l7-rilb",
        "gke-l7-rilb-internal",
        "internal",
    ],
)
def test_class_that_is_not_documented_keeps_the_gap(tmp_path, class_name):
    graph = _scan(
        tmp_path,
        _service(),
        _gateway(class_name=class_name),
        _route(),
        provider="gke",
    )

    assert [state for _, state, _ in _states(graph)] == ["unknown"]
    assert _gaps(graph) == [EXPOSURE_GAP]


@pytest.mark.parametrize(
    ("controller", "state"),
    [
        (GKE_CONTROLLER, "private"),
        ("example.invalid/gateway", "unknown"),
        ("networking.gke.io/gateway-other", "unknown"),
        ("", "unknown"),
        (None, "unknown"),
    ],
)
def test_class_in_the_scan_must_belong_to_the_gke_controller(
    tmp_path, controller, state
):
    """A class of that name that another controller serves is not a GKE one."""
    graph = _scan(
        tmp_path,
        _class("gke-l7-rilb", controller),
        _service(),
        _gateway(class_name="gke-l7-rilb"),
        _route(),
        provider="gke",
    )

    assert [found for _, found, _ in _states(graph)] == [state]
    assert _gaps(graph) == ([] if state == "private" else [EXPOSURE_GAP])


@pytest.mark.parametrize(
    "controllers",
    [
        (GKE_CONTROLLER, "example.invalid/gateway"),
        ("example.invalid/gateway", GKE_CONTROLLER),
    ],
)
def test_class_that_two_manifests_give_to_different_controllers_decides_nothing(
    tmp_path, controllers
):
    graph = _scan(
        tmp_path,
        *(_class("gke-l7-rilb", controller) for controller in controllers),
        _service(),
        _gateway(class_name="gke-l7-rilb"),
        _route(),
        provider="gke",
    )

    assert [state for _, state, _ in _states(graph)] == ["unknown"]
    assert _gaps(graph) == [
        EXPOSURE_GAP,
        ("k8s.node_id_collision", "GatewayClass gke-l7-rilb"),
    ]


def test_class_declared_twice_for_the_gke_controller_decides(tmp_path):
    graph = _scan(
        tmp_path,
        _class("gke-l7-rilb"),
        _class("gke-l7-rilb"),
        _service(),
        _gateway(class_name="gke-l7-rilb"),
        _route(),
        provider="gke",
    )

    assert [state for _, state, _ in _states(graph)] == ["private"]
    assert _gaps(graph) == [("k8s.node_id_collision", "GatewayClass gke-l7-rilb")]


def test_class_of_another_name_does_not_decide(tmp_path):
    graph = _scan(
        tmp_path,
        _class("gke-l7-gxlb", "example.invalid/gateway"),
        _service(),
        _gateway(class_name="gke-l7-rilb"),
        _route(),
        provider="gke",
    )

    assert [state for _, state, _ in _states(graph)] == ["private"]


def test_gateway_class_alone_adds_nothing(tmp_path):
    graph = _scan(tmp_path, _class("gke-l7-rilb"), provider="gke")

    assert _node_ids(graph) == [] and graph.edges == []
    assert graph.coverage.gaps == ()


def test_gateway_class_of_another_group_is_not_read(tmp_path):
    graph = _scan(
        tmp_path,
        _class("gke-l7-rilb", "example.invalid/gateway", api="example.invalid/v1"),
        _service(),
        _gateway(class_name="gke-l7-rilb"),
        _route(),
        provider="gke",
    )

    assert [state for _, state, _ in _states(graph)] == ["private"]
    assert _gaps(graph) == [("k8s.resource_kind_unmodeled", "gke-l7-rilb")]


@pytest.mark.parametrize("spec", ["text", ["a"]])
def test_gateway_class_of_an_invalid_shape_is_rejected(tmp_path, spec):
    doc = _class("gke-l7-rilb")
    doc["spec"] = spec

    with pytest.raises(ValueError, match="app.yaml"):
        _scan(tmp_path, doc, provider="gke")


def test_exposure_is_decided_for_each_gateway(tmp_path):
    internal = _gateway(_listener(hostname="in.example.com"), class_name=INTERNAL[0])
    external = _gateway(_listener(hostname="out.example.com"), class_name=EXTERNAL[0])
    external["metadata"]["name"] = "outer"
    other = _gateway(_listener(hostname="other.example.com"))
    other["metadata"]["name"] = "other"
    route = _route(hostnames=())
    route["spec"]["parentRefs"] = [
        {"name": "edge"},
        {"name": "outer"},
        {"name": "other"},
    ]

    graph = _scan(
        tmp_path, _service(), internal, external, other, route, provider="gke"
    )

    assert [(source, state) for source, state, _ in _states(graph)] == [
        ("endpoint:in.example.com", "private"),
        ("endpoint:other.example.com", "unknown"),
        ("endpoint:out.example.com", "public"),
    ]
    assert _gaps(graph) == [("k8s.gateway_exposure_unknown", "other")]


@pytest.mark.parametrize(
    ("class_name", "score", "severity", "signals"),
    [
        (
            EXTERNAL[0],
            7,
            "high",
            [
                "edge_type=calls",
                "exposure=public",
                "public_source",
                "network_exposure_rule",
            ],
        ),
        (
            INTERNAL[0],
            3,
            "medium",
            ["edge_type=calls", "exposure=private", "network_exposure_rule"],
        ),
    ],
)
def test_new_route_is_scored_by_the_exposure_of_its_gateway(
    tmp_path, class_name, score, severity, signals
):
    graph = _scan(
        tmp_path,
        _service(),
        _gateway(class_name=class_name),
        _route(),
        provider="gke",
    )

    report = assess_diff_risk(compute_diff(BoundaryGraph([], []), graph), graph)

    assert [
        (item["score"], item["severity"], item["signals"])
        for item in report["findings"]
        if item["kind"] == "edge"
    ] == [(score, severity, signals)]


@pytest.mark.parametrize(
    ("arguments", "code", "state", "status"),
    [
        (["--kubernetes-provider", "gke"], 0, "private", "complete"),
        ([], 1, "unknown", "incomplete"),
        (["--kubernetes-provider", "aws"], 1, "unknown", "incomplete"),
    ],
)
def test_internal_gateway_is_a_complete_scan_when_the_provider_is_given(
    tmp_path, arguments, code, state, status
):
    source = tmp_path / "src"
    source.mkdir()
    gateway = _gateway(
        _listener(hostname="*.internal.example.com", **_from("Same")),
        class_name="gke-l7-rilb",
    )
    route = _route(hostnames=["web.internal.example.com"])
    (source / "app.yaml").write_text(
        yaml.safe_dump_all([_service(), gateway, route]), encoding="utf-8"
    )

    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--path",
            str(source),
            "--out",
            str(tmp_path / "out"),
            "--require-complete",
            *arguments,
        ],
    )

    assert result.exit_code == code, result.output
    snapshot = json.loads(
        (tmp_path / "out" / "boundaries.json").read_text(encoding="utf-8")
    )
    assert snapshot["coverage"]["status"] == status
    assert [
        (edge["from_node"], edge["to_node"], edge["exposure"]["state"])
        for edge in snapshot["edges"]
    ] == [("endpoint:web.internal.example.com", "workload:shop:web", state)]
