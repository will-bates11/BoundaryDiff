"""Resources of other projects: policies that the scan records without
evaluating them, entries that it reads, and kinds that it only counts."""

from pathlib import Path

import pytest
import yaml

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import NodeType
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.policy.policy import check_policy

EXAMPLE = Path(__file__).parents[1] / "examples" / "policy.yaml"
WEB = "workload:shop:web"
UNMODELED = "k8s.resource_kind_unmodeled"
EXPOSURE = "k8s.route_exposure_unknown"
UNRESOLVED = "k8s.route_service_unresolved"


def manifest(api, kind, name="web", namespace="shop", **fields):
    metadata = {"name": name, "namespace": namespace, **fields.pop("metadata", {})}
    return {"apiVersion": api, "kind": kind, "metadata": metadata, **fields}


SERVICE = manifest(
    "v1", "Service", spec={"selector": {"app": "web"}, "ports": [{"port": 80}]}
)
WORKLOAD = manifest(
    "apps/v1",
    "Deployment",
    spec={
        "template": {
            "metadata": {"labels": {"app": "web"}},
            "spec": {"automountServiceAccountToken": False, "containers": []},
        }
    },
)


def scan(path, *docs, **options):
    path.mkdir(parents=True, exist_ok=True)
    (path / "a.yaml").write_text(yaml.safe_dump_all(docs), encoding="utf-8")
    return parse_k8s_manifests(str(path), **options)


def gaps(graph):
    return [(gap.code, gap.resource) for gap in graph.coverage.gaps]


def findings(base, head):
    risk = assess_diff_risk(compute_diff(base, head), head)
    return {entry["id"]: entry for entry in risk["findings"]}


def blocked(base, head):
    diff = compute_diff(base, head)
    return bool(check_policy(diff, str(EXAMPLE), assess_diff_risk(diff, head)))


# Policies that are not evaluated.

STRICT = {"spec": {"rules": [{"from": "a"}]}}
OPEN = {"spec": {"rules": [{"from": "world"}]}}
POLICIES = [
    ("cilium.io/v2", "CiliumNetworkPolicy", True, True),
    ("cilium.io/v2", "CiliumClusterwideNetworkPolicy", False, True),
    ("projectcalico.org/v3", "NetworkPolicy", True, True),
    ("projectcalico.org/v3", "GlobalNetworkPolicy", False, True),
    ("crd.antrea.io/v1beta1", "ClusterNetworkPolicy", False, True),
    ("policy.networking.k8s.io/v9", "AdminNetworkPolicy", False, True),
    ("k8s.cni.cncf.io/v1beta1", "MultiNetworkPolicy", True, True),
    ("security.istio.io/v1", "AuthorizationPolicy", True, False),
    ("security.istio.io/v1", "PeerAuthentication", True, False),
    ("security.istio.io/v1", "RequestAuthentication", True, False),
    ("k8s.ovn.org/v1", "EgressFirewall", True, False),
    ("network.openshift.io/v1", "EgressNetworkPolicy", True, False),
]


def policy_id(api, kind, namespaced, name="web"):
    scope = "shop:" if namespaced else ""
    return f"boundary:unevaluated_policy:{kind}.{api.split('/')[0]}:{scope}{name}"


@pytest.mark.parametrize(("api", "kind", "namespaced", "gap"), POLICIES)
def test_change_of_a_policy_that_is_not_evaluated(tmp_path, api, kind, namespaced, gap):
    none = scan(tmp_path / "a", WORKLOAD)
    strict = scan(tmp_path / "b", WORKLOAD, manifest(api, kind, **STRICT))
    loose = scan(tmp_path / "c", WORKLOAD, manifest(api, kind, **OPEN))
    node_id = policy_id(api, kind, namespaced)

    assert gaps(strict) == ([(UNMODELED, "web")] if gap else [])
    assert strict.coverage.inputs == ("a.yaml",)
    assert next(n for n in strict.nodes if n.id == node_id).type == NodeType.BOUNDARY

    removed = findings(strict, none)[node_id]
    assert (removed["change"], removed["score"]) == ("removed", 6)
    assert removed["signals"] == [
        "node_type=boundary",
        "unevaluated_policy_removed",
    ]
    assert removed["reason"] == (
        f"{kind} removed: the scan does not evaluate it, so what it restricted "
        "is unknown"
    )
    assert blocked(strict, none)

    changed = findings(strict, loose)[node_id]
    assert (changed["change"], changed["score"]) == ("modified", 4)
    assert "unevaluated_policy_changed" in changed["signals"]
    assert changed["reason"] == (
        f"{kind} changed: the scan does not evaluate it, so whether it "
        "restricts less is unknown"
    )

    assert node_id not in findings(none, strict)


def test_what_does_not_change_a_policy(tmp_path):
    base = manifest("security.istio.io/v1beta1", "AuthorizationPolicy", **STRICT)
    head = manifest(
        "security.istio.io/v1",
        "AuthorizationPolicy",
        metadata={"labels": {"team": "a"}},
        **STRICT,
        status={"ready": True},
    )
    assert findings(scan(tmp_path / "a", base), scan(tmp_path / "b", head)) == {}


def test_every_rule_of_a_policy_is_recorded(tmp_path):
    # Cilium also takes a list of rules beside spec.
    def policy(path, port):
        rules = [{"ingress": [{"toPorts": [port]}]}]
        return scan(path, manifest("cilium.io/v2", "CiliumNetworkPolicy", specs=rules))

    assert findings(policy(tmp_path / "a", 80), policy(tmp_path / "b", 81))


def test_renamed_policy_is_no_removal(tmp_path):
    api, kind = "cilium.io/v2", "CiliumNetworkPolicy"
    base = scan(tmp_path / "a", manifest(api, kind, **STRICT))
    head = scan(tmp_path / "b", manifest(api, kind, "other", **STRICT))
    removed = findings(base, head)[policy_id(api, kind, True)]
    assert removed["score"] == 1
    assert "unevaluated_policy_replaced" in removed["signals"]
    assert not blocked(base, head)


@pytest.mark.parametrize(
    "other",
    [
        manifest("cilium.io/v2", "CiliumNetworkPolicy", "other", **OPEN),
        manifest("cilium.io/v2", "CiliumNetworkPolicy", "other", "dev", **STRICT),
        manifest("cilium.io/v2", "CiliumClusterwideNetworkPolicy", "other", **STRICT),
    ],
)
def test_policy_that_does_not_replace_another(tmp_path, other):
    api, kind = "cilium.io/v2", "CiliumNetworkPolicy"
    base = scan(tmp_path / "a", manifest(api, kind, **STRICT))
    head = scan(tmp_path / "b", other)
    assert findings(base, head)[policy_id(api, kind, True)]["score"] == 6


def test_content_of_a_policy_is_not_written(tmp_path):
    secret = manifest("cilium.io/v2", "CiliumNetworkPolicy", spec={"token": "canary"})
    assert "canary" not in repr(scan(tmp_path, secret))


def test_policy_declared_twice_records_both(tmp_path):
    policies = [
        manifest("cilium.io/v2", "CiliumNetworkPolicy", **rules)
        for rules in (STRICT, OPEN)
    ]
    both = scan(tmp_path / "a", *policies)
    assert findings(both, scan(tmp_path / "b", policies[0]))
    assert findings(both, scan(tmp_path / "c", policies[1]))
    assert findings(both, scan(tmp_path / "d", *policies[::-1])) == {}


@pytest.mark.parametrize("kind", ["CiliumNetworkPolicy", "EgressFirewall"])
@pytest.mark.parametrize(
    "fields",
    [
        {"metadata": None},
        {"metadata": "x"},
        {"metadata": {}},
        {"metadata": {"name": ["a"]}},
        {"metadata": {"name": "a", "namespace": 5}},
    ],
)
def test_policy_that_no_cluster_takes_has_no_node(tmp_path, kind, fields):
    group = "cilium.io/v2" if kind.startswith("Cilium") else "k8s.ovn.org/v1"
    graph = scan(tmp_path, {"apiVersion": group, "kind": kind, **fields})
    assert graph.nodes == []


def test_policy_that_holds_itself_does_not_stop_the_scan(tmp_path):
    (tmp_path / "a.yaml").write_text(
        "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\n"
        "metadata: {name: web}\nspec: &a {b: *a}\n",
        encoding="utf-8",
    )
    assert len(parse_k8s_manifests(str(tmp_path)).nodes) == 1


def test_policy_of_an_environment(tmp_path):
    policy = manifest("k8s.ovn.org/v1", "EgressFirewall", **STRICT)
    graph = scan(tmp_path, policy, environment="dev")
    assert [node.id for node in graph.nodes] == [
        "boundary:unevaluated_policy:dev/EgressFirewall.k8s.ovn.org:shop:web"
    ]


def test_kind_of_another_group_is_no_policy(tmp_path):
    other = manifest("example.invalid/v1", "AuthorizationPolicy", **STRICT)
    graph = scan(tmp_path, other)
    assert graph.nodes == [] and gaps(graph) == []


@pytest.mark.parametrize("record", [None, 5, ["a"], {"a": 1}])
def test_malformed_record_of_a_policy_hides_nothing(tmp_path, record):
    policy = manifest("k8s.ovn.org/v1", "EgressFirewall", **STRICT)
    base, head = scan(tmp_path / "a", policy), scan(tmp_path / "b", policy)
    base.nodes[0].metadata = record if isinstance(record, dict) else {"digests": record}
    assert findings(base, scan(tmp_path / "c"))
    assert findings(base, head)[base.nodes[0].id]["score"] == 4


# An OpenShift Route.


def route(metadata=None, **spec):
    spec = {"host": "www.example.com", "to": {"kind": "Service", "name": "web"}, **spec}
    return manifest(
        "route.openshift.io/v1", "Route", spec=spec, metadata=metadata or {}
    )


def entries(graph):
    return [
        (edge.from_node, edge.to_node, edge.reason)
        for edge in graph.edges
        if edge.from_node.startswith("endpoint:")
    ]


def test_route_is_an_entry_with_unknown_exposure(tmp_path):
    base = scan(tmp_path / "a", WORKLOAD, SERVICE)
    head = scan(tmp_path / "b", WORKLOAD, SERVICE, route())

    (edge,) = [e for e in head.edges if e.from_node == "endpoint:www.example.com"]
    assert edge.to_node == WEB
    assert edge.exposure.state.value == "unknown"
    assert edge.exposure.basis == "Router of an OpenShift Route not established"
    assert edge.reason == "OpenShift Route / to port any"
    assert gaps(head) == [(EXPOSURE, "web")]
    assert blocked(base, head) and not blocked(head, base)


@pytest.mark.parametrize(
    ("spec", "host", "reason"),
    [
        ({"path": "/api"}, "www.example.com", "OpenShift Route /api to port any"),
        (
            {"port": {"targetPort": "https"}},
            "www.example.com",
            "OpenShift Route / to port https",
        ),
        ({"host": None}, "*", "OpenShift Route / to port any"),
        ({"host": ""}, "*", "OpenShift Route / to port any"),
        (
            {"wildcardPolicy": "Subdomain"},
            "*.example.com",
            "OpenShift Route / to port any",
        ),
        (
            {"wildcardPolicy": "None"},
            "www.example.com",
            "OpenShift Route / to port any",
        ),
        ({"to": {"name": "web"}}, "www.example.com", "OpenShift Route / to port any"),
    ],
)
def test_fields_of_a_route(tmp_path, spec, host, reason):
    graph = scan(tmp_path, SERVICE, route(**spec))
    assert entries(graph) == [(f"endpoint:{host}", WEB, reason)]


def test_alternate_backends_of_a_route(tmp_path):
    others = [
        {"kind": "Service", "name": "b"},
        {"kind": "Service", "name": "off", "weight": 0},
        {"kind": "Other", "name": "c"},
        {"kind": "Service"},
    ]
    graph = scan(tmp_path, SERVICE, route(alternateBackends=others))
    assert [target for _, target, _ in entries(graph)] == [
        WEB,
        "workload:shop:b",
        "workload:shop:off",
    ]
    held = {edge.to_node: edge.restrictions for edge in graph.edges}
    assert held["workload:shop:off"] == ("weight 0",) and held["workload:shop:b"] == ()
    assert gaps(graph) == [
        ("k8s.route_backend_unmodeled", "web"),
        (EXPOSURE, "web"),
        (UNRESOLVED, "web"),
    ]


@pytest.mark.parametrize(
    "key",
    [
        "haproxy.router.openshift.io/ip_whitelist",
        "haproxy.router.openshift.io/ip_allowlist",
    ],
)
def test_removed_allowlist_of_a_route_is_a_finding(tmp_path, key):
    limited = {"annotations": {key: "10.0.0.0/8 192.0.2.1"}}
    base = scan(tmp_path / "a", SERVICE, route(limited))
    head = scan(tmp_path / "b", SERVICE, route())
    assert base.edges[0].restrictions == ("sources 10.0.0.0/8, 192.0.2.1/32",)
    assert blocked(base, head) and not blocked(head, base)


@pytest.mark.parametrize("host", ["public", "private", "cidr:10.0.0.0/8"])
def test_host_of_a_route_that_is_a_reserved_id(tmp_path, host):
    graph = scan(tmp_path, SERVICE, route(host=host))
    assert ("k8s.node_id_collision", "web") in gaps(graph)


@pytest.mark.parametrize(
    "spec", [{"to": "web"}, {"to": []}, {"alternateBackends": {}}, {"host": ["a"]}]
)
def test_malformed_route_names_its_file(tmp_path, spec):
    with pytest.raises(ValueError, match="a.yaml"):
        scan(tmp_path, SERVICE, route(**spec))


def test_route_of_another_group_is_no_entry(tmp_path):
    other = {**route(), "apiVersion": "example.invalid/v1"}
    graph = scan(tmp_path, SERVICE, other)
    assert entries(graph) == [] and gaps(graph) == []


# An Istio VirtualService.

TO_WEB = {"destination": {"host": "web", "port": {"number": 80}}}


def virtual_service(name="web", namespace="shop", **spec):
    spec = {
        "hosts": ["www.example.com"],
        "gateways": ["edge"],
        "http": [{"route": [TO_WEB]}],
        **spec,
    }
    spec = {key: value for key, value in spec.items() if value is not None}
    return manifest(
        "networking.istio.io/v1", "VirtualService", name, namespace, spec=spec
    )


def test_virtual_service_is_an_entry_with_unknown_exposure(tmp_path):
    base = scan(tmp_path / "a", WORKLOAD, SERVICE)
    head = scan(tmp_path / "b", WORKLOAD, SERVICE, virtual_service())

    (edge,) = [e for e in head.edges if e.from_node == "endpoint:www.example.com"]
    assert (edge.to_node, edge.exposure.state.value) == (WEB, "unknown")
    assert edge.exposure.basis == "Gateway of an Istio VirtualService not established"
    assert edge.reason == "Istio VirtualService http / to port 80"
    assert gaps(head) == [(EXPOSURE, "web")]
    assert blocked(base, head) and not blocked(head, base)


@pytest.mark.parametrize("gateways", [None, [], ["mesh"]])
def test_virtual_service_of_the_mesh_is_no_entry(tmp_path, gateways):
    graph = scan(tmp_path, SERVICE, virtual_service(gateways=gateways))
    assert entries(graph) == []
    assert not any(node.id.startswith("endpoint:") for node in graph.nodes)
    assert gaps(graph) == [(UNMODELED, "web")]
    assert "alone" in graph.coverage.gaps[0].message


def test_virtual_service_of_the_mesh_and_a_gateway_is_an_entry(tmp_path):
    graph = scan(tmp_path, SERVICE, virtual_service(gateways=["mesh", "ns/edge"]))
    assert len(entries(graph)) == 1


@pytest.mark.parametrize(
    ("host", "target"),
    [
        ("web", WEB),
        ("web.shop.svc.cluster.local", WEB),
        ("web.other.svc.cluster.local", "workload:other:web"),
        ("web.other", "workload:other:web"),
    ],
)
def test_destination_of_a_virtual_service(tmp_path, host, target):
    rule = {"route": [{"destination": {"host": host}}]}
    graph = scan(tmp_path, SERVICE, virtual_service(http=[rule]))
    assert entries(graph) == [
        (
            "endpoint:www.example.com",
            target,
            "Istio VirtualService http / to port any",
        )
    ]


@pytest.mark.parametrize("host", ["api.example.com", "", 5, None])
def test_destination_that_is_no_service_is_a_gap(tmp_path, host):
    rule = {"route": [{"destination": {"host": host}}]}
    graph = scan(tmp_path, SERVICE, virtual_service(http=[rule]))
    assert entries(graph) == []
    assert ("k8s.route_backend_unmodeled", "web") in gaps(graph)
    # The host is an entry although nothing behind it is known.
    assert "endpoint:www.example.com" in {node.id for node in graph.nodes}


def test_every_protocol_and_mirror_of_a_virtual_service(tmp_path):
    def to(name):
        return {"destination": {"host": name}}

    graph = scan(
        tmp_path,
        virtual_service(
            hosts=["a.example.com", "b.example.com"],
            http=[
                {
                    "route": [to("one")],
                    "mirror": {"host": "two"},
                    "mirrors": [to("three")],
                },
                {"redirect": {"uri": "/x"}},
            ],
            tls=[{"route": [to("four")]}],
            tcp=[{"route": [to("five")]}],
        ),
    )
    targets = {
        (target.rsplit(":", 1)[1], reason) for _, target, reason in entries(graph)
    }
    assert targets == {
        ("one", "Istio VirtualService http / to port any"),
        ("two", "Istio VirtualService http / mirrored to port any"),
        ("three", "Istio VirtualService http / mirrored to port any"),
        ("four", "Istio VirtualService tls to port any"),
        ("five", "Istio VirtualService tcp to port any"),
    }
    assert len(entries(graph)) == 10


def test_paths_of_a_virtual_service(tmp_path):
    match = [
        {"uri": {"prefix": "/api"}},
        {"uri": {"exact": "/x"}, "ignoreUriCase": True, "name": "n"},
    ]
    graph = scan(
        tmp_path, SERVICE, virtual_service(http=[{"match": match, "route": [TO_WEB]}])
    )
    assert entries(graph)[0][2] == (
        "Istio VirtualService http exact /x, prefix /api to port 80"
    )
    assert graph.edges[0].restrictions == ()


def test_rule_for_the_mesh_alone_is_no_entry(tmp_path):
    rules = [
        {"match": [{"gateways": ["mesh"]}], "route": [{"destination": {"host": "a"}}]},
        {
            "match": [{"gateways": ["mesh"]}, {"gateways": ["edge"]}],
            "route": [{"destination": {"host": "b"}}],
        },
    ]
    graph = scan(tmp_path, virtual_service(gateways=["mesh", "edge"], http=rules))
    assert [target for _, target, _ in entries(graph)] == ["workload:shop:b"]


def test_condition_that_leaves_a_virtual_service_is_a_finding(tmp_path):
    def with_match(path, *match):
        rule = {"match": list(match), "route": [TO_WEB]}
        return scan(path, SERVICE, virtual_service(http=[rule]))

    header = {"headers": {"x-key": {"exact": "canary-value"}}}
    base = with_match(tmp_path / "a", header)
    (held,) = base.edges[0].restrictions
    assert held.startswith("match on headers sha256:")
    assert "canary-value" not in repr(base)

    head = scan(tmp_path / "b", SERVICE, virtual_service())
    assert blocked(base, head) and not blocked(head, base)
    # One way through without the header is enough.
    either = with_match(tmp_path / "c", header, {"uri": {"prefix": "/"}})
    assert either.edges[0].restrictions == ()
    other = with_match(tmp_path / "d", {"headers": {"x-key": {"exact": "b"}}})
    assert other.edges[0].restrictions != base.edges[0].restrictions


def test_weight_of_a_destination(tmp_path):
    rule = {"route": [{**TO_WEB, "weight": 0}, {"destination": {"host": "b"}}]}
    graph = scan(tmp_path, SERVICE, virtual_service(http=[rule]))
    held = {edge.to_node: edge.restrictions for edge in graph.edges}
    assert held == {WEB: ("weight 0",), "workload:shop:b": ()}


def test_only_destination_of_a_rule_takes_every_request(tmp_path):
    # Istio ignores the weight where there is one destination.
    rule = {"route": [{**TO_WEB, "weight": 0}]}
    graph = scan(tmp_path, SERVICE, virtual_service(http=[rule]))
    assert graph.edges[0].restrictions == ()


def test_delegate_of_a_virtual_service(tmp_path):
    root = virtual_service(http=[{"delegate": {"name": "inner", "namespace": "team"}}])
    inner = virtual_service("inner", "team", hosts=None, gateways=None)
    graph = scan(tmp_path / "a", root, inner)
    assert [target for _, target, _ in entries(graph)] == ["workload:team:web"]
    assert UNMODELED not in dict(gaps(graph))

    alone = scan(tmp_path / "b", root)
    assert entries(alone) == []
    assert ("k8s.route_backend_unmodeled", "web") in gaps(alone)


def test_delegate_of_the_same_namespace(tmp_path):
    root = virtual_service(http=[{"delegate": {"name": "inner"}}])
    inner = virtual_service("inner", hosts=None, gateways=None)
    assert [target for _, target, _ in entries(scan(tmp_path, root, inner))] == [WEB]


def test_delegate_that_names_itself_ends(tmp_path):
    root = virtual_service(http=[{"delegate": {"name": "web"}}])
    graph = scan(tmp_path, root)
    assert entries(graph) == []


@pytest.mark.parametrize(
    "spec",
    [
        {"hosts": "a"},
        {"hosts": [5]},
        {"gateways": "edge"},
        {"http": {}},
        {"http": ["a"]},
        {"http": [{"route": {}}]},
        {"http": [{"match": "a", "route": [TO_WEB]}]},
    ],
)
def test_malformed_virtual_service_names_its_file(tmp_path, spec):
    with pytest.raises(ValueError, match="a.yaml"):
        scan(tmp_path, SERVICE, virtual_service(**spec))


def test_entry_of_an_environment(tmp_path):
    graph = scan(tmp_path, SERVICE, route(), environment="dev")
    assert entries(graph)[0][:2] == (
        "endpoint:dev/www.example.com",
        "workload:dev/shop:web",
    )


# Entries that are not read.


@pytest.mark.parametrize(
    ("api", "kind"),
    [
        ("projectcontour.io/v1", "HTTPProxy"),
        ("traefik.io/v1alpha1", "IngressRoute"),
        ("getambassador.io/v3alpha1", "Mapping"),
        ("networking.istio.io/v1", "Gateway"),
        ("serving.knative.dev/v1", "Service"),
        ("serving.knative.dev/v1", "Route"),
        ("serving.knative.dev/v1beta1", "DomainMapping"),
        ("configuration.konghq.com/v1beta1", "TCPIngress"),
        ("configuration.konghq.com/v1beta1", "UDPIngress"),
        ("zalando.org/v1", "RouteGroup"),
        ("example.invalid/v1", "VirtualService"),
    ],
)
def test_entry_that_is_not_read_is_an_endpoint(tmp_path, api, kind):
    none = scan(tmp_path / "a", SERVICE)
    base = scan(tmp_path / "b", SERVICE, manifest(api, kind, **STRICT))
    head = scan(tmp_path / "c", SERVICE, manifest(api, kind, **OPEN))
    node_id = f"endpoint:unread:{kind}.{api.split('/')[0]}:shop:web"

    held = next(node for node in base.nodes if node.id == node_id)
    assert held.type == NodeType.ENDPOINT and held.metadata["exposure"] == "unknown"
    assert gaps(base) == [(UNMODELED, "web")]
    assert findings(none, base)[node_id]["score"] == 3
    assert findings(base, head)[node_id]["score"] == 3
    assert node_id not in findings(base, none)


def test_entry_without_a_version(tmp_path):
    doc = manifest("", "HTTPProxy")
    assert [node.id for node in scan(tmp_path, doc).nodes] == [
        "endpoint:unread:HTTPProxy:shop:web"
    ]


# Kinds that are counted.


@pytest.mark.parametrize(
    ("docs", "count"),
    [
        ([SERVICE, WORKLOAD], 0),
        ([manifest("v1", "ConfigMap", data={"a": "b"})], 1),
        ([manifest("v1", "Secret", type="Opaque")], 1),
        ([manifest("apiextensions.k8s.io/v1", "CustomResourceDefinition")] * 2, 2),
        ([manifest("cilium.io/v2", "CiliumNetworkPolicy")], 1),
        ([manifest("k8s.ovn.org/v1", "EgressFirewall")], 1),
        ([manifest("projectcontour.io/v1", "HTTPProxy")], 1),
        ([manifest("policy.networking.k8s.io/v9", "AdminNetworkPolicy")], 1),
        ([manifest("example.invalid/v1", "EnvoyProxy")], 1),
        ([route(), virtual_service()], 0),
        ([virtual_service(gateways=["mesh"])], 1),
        # Neither of these is a resource of a cluster.
        ([manifest("kustomize.config.k8s.io/v1beta1", "Kustomization")], 0),
        ([{"kind": "Thing", "metadata": {"name": "a"}}], 0),
        ([{"apiVersion": "v1", "kind": ["ConfigMap"]}], 0),
        ([{"services": {"web": {}}}], 0),
    ],
)
def test_resources_that_are_not_read_are_counted(tmp_path, docs, count):
    assert scan(tmp_path, *docs).coverage.unmodeled_resources == count


def test_ordinary_kinds_do_not_make_a_scan_incomplete(tmp_path):
    graph = scan(
        tmp_path,
        SERVICE,
        manifest("v1", "ConfigMap"),
        manifest("apiextensions.k8s.io/v1", "CustomResourceDefinition"),
    )
    assert graph.coverage.status == "complete"
    assert graph.coverage.unmodeled_resources == 2


def test_config_map_that_is_read_is_not_counted(tmp_path):
    auth = manifest("v1", "ConfigMap", "aws-auth", "kube-system", data={})
    assert scan(tmp_path / "a", auth).coverage.unmodeled_resources == 0
    options = manifest("v1", "ConfigMap", "options", data={"service": "{}"})
    ref = {"group": "", "kind": "ConfigMap", "name": "options"}
    gateway = manifest(
        "gateway.networking.k8s.io/v1",
        "Gateway",
        spec={
            "gatewayClassName": "istio",
            "infrastructure": {"parametersRef": ref},
            "listeners": [],
        },
    )
    assert scan(tmp_path / "b", options, gateway).coverage.unmodeled_resources == 0
    defaults = manifest(
        "v1",
        "ConfigMap",
        metadata={"labels": {"gateway.istio.io/defaults-for-class": "istio"}},
    )
    assert scan(tmp_path / "c", defaults).coverage.unmodeled_resources == 0


def inner_service(name, **spec):
    return virtual_service(name, hosts=None, gateways=None, **spec)


def test_delegate_takes_what_its_rule_asks(tmp_path):
    match = [{"uri": {"prefix": "/a"}, "headers": {"x": {"exact": "b"}}}]
    root = virtual_service(http=[{"match": match, "delegate": {"name": "inner"}}])
    graph = scan(tmp_path, SERVICE, root, inner_service("inner"))
    (edge,) = graph.edges[:1]
    assert edge.reason == "Istio VirtualService http prefix /a to port 80"
    assert edge.restrictions[0].startswith("match on headers sha256:")
    assert [item.resource_name for item in edge.evidence] == ["web", "inner"]


def test_delegate_of_a_delegate_is_not_followed(tmp_path):
    root = virtual_service(http=[{"delegate": {"name": "one"}}])
    one = inner_service("one", http=[{"delegate": {"name": "two"}}])
    two = inner_service("two", http=[{"delegate": {"name": "one"}}])
    graph = scan(tmp_path, root, one, two)
    assert entries(graph) == []
    assert ("k8s.route_backend_unmodeled", "web") in gaps(graph)


@pytest.mark.parametrize(
    "extra",
    [
        {"name": "n"},
        {"ignoreUriCase": True},
        {"gateways": ["edge"]},
        {"sniHosts": ["www.example.com"]},
    ],
)
def test_part_of_a_match_that_is_no_condition(tmp_path, extra):
    rule = {"match": [{"uri": {"prefix": "/"}, **extra}], "route": [TO_WEB]}
    graph = scan(tmp_path, SERVICE, virtual_service(http=[rule]))
    assert graph.edges[0].restrictions == ()


def test_stream_rule_for_the_mesh_alone_is_no_entry(tmp_path):
    rule = {"match": [{"gateways": ["mesh"]}], "route": [TO_WEB]}
    graph = scan(tmp_path, SERVICE, virtual_service(http=None, tcp=[rule]))
    assert entries(graph) == []


def test_host_that_is_listed_twice_is_one_entry(tmp_path):
    graph = scan(tmp_path, virtual_service(hosts=["public", "public"]))
    assert len(entries(graph)) == 1
    assert gaps(graph).count(("k8s.node_id_collision", "web")) == 1


def test_wildcard_of_a_host_with_one_label(tmp_path):
    graph = scan(tmp_path, SERVICE, route(host="local", wildcardPolicy="Subdomain"))
    assert entries(graph)[0][0] == "endpoint:local"


def test_unread_entry_of_an_environment(tmp_path):
    proxy = manifest("projectcontour.io/v1", "HTTPProxy", spec={})
    graph = scan(tmp_path, proxy, environment="dev")
    assert [node.id for node in graph.nodes] == [
        "endpoint:unread:dev/HTTPProxy.projectcontour.io:shop:web"
    ]


def test_policy_without_a_name_has_no_node(tmp_path):
    graph = scan(tmp_path, manifest("k8s.ovn.org/v1", "EgressFirewall", name=""))
    assert graph.nodes == [] and graph.coverage.inputs == ()


def test_policy_that_is_no_gap_is_an_input(tmp_path):
    graph = scan(tmp_path, manifest("k8s.ovn.org/v1", "EgressFirewall", **STRICT))
    assert graph.coverage.inputs == ("a.yaml",) and gaps(graph) == []


def test_malformed_records_are_not_taken_for_a_new_name(tmp_path):
    base = scan(tmp_path / "a", manifest("k8s.ovn.org/v1", "EgressFirewall"))
    head = scan(tmp_path / "b", manifest("k8s.ovn.org/v1", "EgressFirewall", "b"))
    for graph in (base, head):
        graph.nodes[0].metadata = {}
    assert findings(base, head)[base.nodes[0].id]["score"] == 6


@pytest.mark.parametrize(
    ("doc", "count"),
    [
        (manifest("example.invalid/v1", "ConfigMap"), 1),
        (manifest("v1", "Secret"), 1),
        ({"apiVersion": "v1", "kind": "List"}, 0),
    ],
)
def test_count_of_resources_that_look_like_others(tmp_path, doc, count):
    assert scan(tmp_path, doc).coverage.unmodeled_resources == count
