"""What a Service sends its traffic to, and who reaches it that way."""

from pathlib import Path

import pytest

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import SERVICE_BACKEND, ExposureState
from boundarydiff.parsers import limits
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.policy.policy import check_policy

GAP = "k8s.service_backend_unresolved"
EXAMPLE = Path(__file__).parents[1] / "examples" / "policy.yaml"


def scan(tmp_path, *documents):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "a.yaml").write_text("\n---\n".join(documents), encoding="utf-8")
    return parse_k8s_manifests(str(tmp_path))


def workload(name, image="x/app:1", labels=None, namespace="shop"):
    labels = f"{{app: {name}}}" if labels is None else labels
    return (
        "apiVersion: apps/v1\nkind: Deployment\n"
        f"metadata: {{name: {name}, namespace: {namespace}}}\n"
        f"spec:\n  selector: {{matchLabels: {{app: {name}}}}}\n"
        f"  template:\n    metadata: {{labels: {labels}}}\n"
        "    spec: {automountServiceAccountToken: false, "
        f"containers: [{{name: c, image: '{image}'}}]}}"
    )


def service(name="front", selector="{app: web}", more="type: LoadBalancer", port=8080):
    chosen = f"selector: {selector}, " if selector else ""
    return (
        "apiVersion: v1\nkind: Service\n"
        f"metadata: {{name: {name}, namespace: shop}}\n"
        f"spec: {{{chosen}ports: [{{port: 443, targetPort: {port}}}], {more}}}"
    )


PODS = (workload("web"), workload("admin"), workload("pg", "postgres:16"))


def backends(graph):
    return {
        (edge.from_node.rsplit(":", 1)[1], edge.to_node.split(":", 1)[1]): (
            edge.exposure.state if edge.exposure else None
        )
        for edge in graph.edges
        if edge.reason == SERVICE_BACKEND
    }


def findings(base, head):
    risk = assess_diff_risk(compute_diff(base, head), head)
    return {item["id"]: item for item in risk["findings"]}


def gaps(graph):
    return [(gap.code, gap.resource) for gap in graph.coverage.gaps]


def blocked(base, head):
    diff = compute_diff(base, head)
    return check_policy(diff, str(EXAMPLE), assess_diff_risk(diff, head))


@pytest.mark.parametrize(("name", "score"), [("admin", 6), ("pg", 9)])
def test_public_service_that_is_pointed_elsewhere_is_reported(tmp_path, name, score):
    base = scan(tmp_path / "a", *PODS, service())
    head = scan(tmp_path / "b", *PODS, service(selector=f"{{app: {name}}}"))

    assert backends(base) == {("front", "shop:web"): ExposureState.PUBLIC}
    found = findings(base, head)[f"workload:shop:front->workload:shop:{name}:calls"]
    assert found["score"] == score
    assert "public_source" in found["signals"]
    assert blocked(base, head)


def test_ingress_in_front_of_a_service_counts(tmp_path):
    ingress = (
        "apiVersion: networking.k8s.io/v1\nkind: Ingress\n"
        "metadata: {name: site, namespace: shop, annotations: "
        "{kubernetes.io/ingress.class: alb, alb.ingress.kubernetes.io/scheme: %s}}\n"
        "spec: {rules: [{host: a.example.com, http: {paths: [{path: /, "
        "backend: {service: {name: front, port: {number: 443}}}}]}}]}"
    )
    inside = service(more="type: ClusterIP")
    for scheme, state in (
        ("internet-facing", ExposureState.PUBLIC),
        ("internal", ExposureState.PRIVATE),
        ("other", ExposureState.UNKNOWN),
    ):
        graph = scan(tmp_path / scheme, *PODS, inside, ingress % scheme)
        assert backends(graph) == {("front", "shop:web"): state}

    # The widest of several ways in decides.
    both = scan(tmp_path / "both", *PODS, service(), ingress % "internal")
    assert backends(both) == {("front", "shop:web"): ExposureState.PUBLIC}


def test_route_of_a_gateway_in_front_of_a_service_counts(tmp_path):
    gateway = (
        "apiVersion: gateway.networking.k8s.io/v1\nkind: Gateway\n"
        "metadata: {name: edge, namespace: shop}\n"
        "spec: {gatewayClassName: other, "
        "listeners: [{name: http, port: 80, protocol: HTTP}]}"
    )
    route = (
        "apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\n"
        "metadata: {name: site, namespace: shop}\n"
        "spec: {parentRefs: [{name: edge}], hostnames: [a.example.com], "
        "rules: [{backendRefs: [{name: front, port: 443}]}]}"
    )
    graph = scan(tmp_path, *PODS, service(more="type: ClusterIP"), gateway, route)
    assert backends(graph) == {("front", "shop:web"): ExposureState.UNKNOWN}


def test_service_inside_the_cluster_has_no_exposure(tmp_path):
    base = scan(tmp_path / "a", *PODS)
    head = scan(tmp_path / "b", *PODS, service(more="type: ClusterIP"))

    assert backends(head) == {("front", "shop:web"): None}
    found = findings(base, head)["workload:shop:front->workload:shop:web:calls"]
    assert found["score"] == 2
    assert not blocked(base, head)


def test_service_selects_by_all_its_labels_in_its_own_namespace(tmp_path):
    graph = scan(
        tmp_path,
        workload("a", labels="{app: x, tier: front}"),
        workload("b", labels="{app: x, tier: back}"),
        workload("e", labels="{app: y, tier: front}"),
        workload("c", labels="{app: x, tier: front}", namespace="ops"),
        workload("d", labels="{app: x, tier: front, more: y}"),
        service(selector="{app: x, tier: front}"),
    )
    assert set(backends(graph)) == {("front", "shop:a"), ("front", "shop:d")}


def test_service_of_the_same_name_is_the_workload(tmp_path):
    graph = scan(tmp_path, *PODS, service("web"))
    assert backends(graph) == {}
    # It still shows when it is pointed at another workload.
    other = scan(tmp_path / "b", *PODS, service("web", "{app: admin}"))
    assert findings(graph, other)["workload:shop:web->workload:shop:admin:calls"]


def test_renamed_service_does_not_widen_what_reaches_the_pods(tmp_path):
    base = scan(tmp_path / "a", *PODS, service())
    head = scan(tmp_path / "b", *PODS, service("edge"))

    found = findings(base, head)["workload:shop:edge->workload:shop:web:calls"]
    assert (found["score"], found["signals"][1:]) == (1, ["access_not_widened"])


def test_second_service_like_the_first_does_not_widen_either(tmp_path):
    base = scan(tmp_path / "a", *PODS, service())
    head = scan(tmp_path / "b", *PODS, service(), service("edge"))

    found = findings(base, head)["workload:shop:edge->workload:shop:web:calls"]
    assert found["score"] == 1


def test_new_way_in_is_no_backend_of_a_service(tmp_path):
    # The pods were reached through another Service, and this is a new entry.
    base = scan(tmp_path / "a", *PODS, service())
    head = scan(tmp_path / "b", *PODS, service(), service("web"))

    found = findings(base, head)["endpoint:public->workload:shop:web:calls"]
    assert "public_source" in found["signals"]


def test_renamed_service_that_is_more_open_is_a_widening(tmp_path):
    base = scan(tmp_path / "a", *PODS, service(more="type: ClusterIP"))
    head = scan(tmp_path / "b", *PODS, service("edge"))
    kept = scan(tmp_path / "c", *PODS, service(more="type: ClusterIP"), service("edge"))

    for graph in (head, kept):
        found = findings(base, graph)["workload:shop:edge->workload:shop:web:calls"]
        assert found["score"] == 6


def test_service_that_becomes_public_shows_on_the_pods(tmp_path):
    base = scan(tmp_path / "a", *PODS, service(more="type: ClusterIP"))
    head = scan(tmp_path / "b", *PODS, service())

    found = findings(base, head)["workload:shop:front->workload:shop:web:calls"]
    assert (found["change"], found["score"]) == ("modified", 6)


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (service(port=8080), service(port=9000)),
        (service(selector="{app: web}"), service(selector="{app: outside}")),
    ],
)
def test_ports_and_selector_are_recorded(tmp_path, before, after):
    base, head = scan(tmp_path / "a", *PODS, before), scan(tmp_path / "b", *PODS, after)
    found = findings(base, head)["workload:shop:front"]
    assert "changed=service" in found["signals"]


def test_record_of_a_service(tmp_path):
    ports = (
        "[{port: 80}, {port: 443, targetPort: https, protocol: TCP}, "
        "{port: 53, targetPort: 53, protocol: UDP}]"
    )
    text = service().replace("[{port: 443, targetPort: 8080}]", ports)
    (node,) = [
        node for node in scan(tmp_path, text).nodes if node.id == "workload:shop:front"
    ]
    assert node.metadata["service"] == {
        "selector": {"app": "web"},
        "ports": ["443/TCP to https", "53/UDP", "80/TCP"],
    }


# Services without a selector.


def endpoints(address, name="front"):
    return (
        "apiVersion: v1\nkind: Endpoints\n"
        f"metadata: {{name: {name}, namespace: shop}}\n"
        f"subsets: [{{addresses: [{{ip: {address}}}], ports: [{{port: 443}}]}}]"
    )


def endpoint_slice(address, name="front", kind="IPv4"):
    return (
        "apiVersion: discovery.k8s.io/v1\nkind: EndpointSlice\n"
        "metadata: {name: s1, namespace: shop, "
        f"labels: {{kubernetes.io/service-name: {name}}}}}\n"
        f"addressType: {kind}\nendpoints: [{{addresses: ['{address}']}}]"
    )


@pytest.mark.parametrize("declared", [endpoints, endpoint_slice])
def test_addresses_of_a_service_without_a_selector(tmp_path, declared):
    base = scan(tmp_path / "a", service(selector=""), declared("10.0.0.5"))
    head = scan(tmp_path / "b", service(selector=""), declared("10.0.9.9"))

    assert backends(base) == {("front", "cidr:10.0.0.5/32"): ExposureState.PUBLIC}
    assert gaps(base) == []
    edge = "workload:shop:front->endpoint:cidr:10.0.9.9/32:calls"
    assert findings(base, head)[edge]["score"] == 6


def test_slice_adds_to_the_pods_and_endpoints_do_not(tmp_path):
    # The control plane replaces the Endpoints of a Service with a selector.
    first = scan(tmp_path / "a", *PODS, service(), endpoints("10.0.0.5"))
    second = scan(tmp_path / "b", *PODS, service(), endpoint_slice("10.0.0.5"))

    assert set(backends(first)) == {("front", "shop:web")}
    assert set(backends(second)) == {
        ("front", "shop:web"),
        ("front", "cidr:10.0.0.5/32"),
    }


def test_slice_can_hold_a_host_name(tmp_path):
    text = endpoint_slice("db.example.net", kind="FQDN")
    graph = scan(tmp_path, service(selector=""), text)
    assert set(backends(graph)) == {("front", "db.example.net")}


def test_backend_that_is_not_known_is_a_gap(tmp_path):
    assert gaps(scan(tmp_path / "a", service(selector=""))) == [(GAP, "front")]
    assert gaps(scan(tmp_path / "b", endpoints("10.0.0.5"))) == [(GAP, "front")]
    assert gaps(scan(tmp_path / "c", endpoint_slice("10.0.0.5"))) == [(GAP, "s1")]
    # The labels of these pods are not all shown.
    unlabeled = workload("web").replace("metadata: {labels: {app: web}}", "")
    graph = scan(tmp_path / "d", unlabeled, service(selector="{app: web, x: y}"))
    assert gaps(graph) == [(GAP, "front")]
    assert backends(graph) == {}


@pytest.mark.parametrize(
    ("namespace", "selector"),
    [("shop", "{app: other, x: y}"), ("ops", "{app: web, x: y}")],
)
def test_pods_that_cannot_be_selected_are_no_gap(tmp_path, namespace, selector):
    unlabeled = workload("web", namespace=namespace)
    unlabeled = unlabeled.replace("metadata: {labels: {app: web}}", "")
    assert gaps(scan(tmp_path, unlabeled, service(selector=selector))) == []


def test_slice_of_no_service_is_left_alone(tmp_path):
    text = endpoint_slice("10.0.0.5").replace(
        "labels: {kubernetes.io/service-name: front}", "labels: {a: b}"
    )
    graph = scan(tmp_path, text)
    assert graph.edges == [] and gaps(graph) == []


@pytest.mark.parametrize("address", ["not-an-address", "5", "null"])
def test_malformed_address_ends_the_scan(tmp_path, address):
    with pytest.raises(ValueError, match=r"a\.yaml"):
        scan(tmp_path, service(selector=""), endpoints(address))


def external(name):
    return service("up", "", f"type: ExternalName, externalName: {name}")


def test_external_name_is_a_relationship(tmp_path):
    base = scan(tmp_path / "a", external("api.internal.example"))
    head = scan(tmp_path / "b", external("Evil.example.net."))

    assert gaps(base) == []
    found = findings(base, head)
    assert found["workload:shop:up->endpoint:evil.example.net:calls"]
    assert found["endpoint:evil.example.net"]["score"] >= 3


@pytest.mark.parametrize("name", ["public", "'cidr:10.0.0.0/8'"])
def test_external_name_with_a_reserved_id_is_a_gap(tmp_path, name):
    graph = scan(tmp_path, external(name))
    assert gaps(graph) == [("k8s.node_id_collision", "up")]


def test_services_with_too_many_relationships_are_refused(tmp_path, monkeypatch):
    pods = [workload(f"w{n}", labels="{app: web}") for n in range(4)]
    services = [service(f"s{n}") for n in range(3)]
    monkeypatch.setattr(limits, "MAX_RELATIONSHIPS", 12)
    assert len(backends(scan(tmp_path / "a", *pods, *services))) == 12
    monkeypatch.setattr(limits, "MAX_RELATIONSHIPS", 11)
    with pytest.raises(ValueError, match="gives more than 11 relationships"):
        scan(tmp_path / "b", *pods, *services)


# Lists.

BINDING = (
    "metadata: {name: ci-admin}, "
    "roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: %s}, "
    "subjects: [{kind: ServiceAccount, name: ci, namespace: build}]"
)
RBAC = "apiVersion: rbac.authorization.k8s.io/v1"
TYPED = f"{RBAC}, kind: ClusterRoleBinding, "


@pytest.mark.parametrize(
    ("header", "item"),
    [
        ("apiVersion: v1\nkind: List", TYPED),
        (f"{RBAC}\nkind: ClusterRoleBindingList", TYPED),
        # The API server leaves both out of the items of a typed list.
        (f"{RBAC}\nkind: ClusterRoleBindingList", ""),
    ],
)
def test_items_of_a_list_are_read(tmp_path, header, item):
    def text(role):
        return f"{header}\nitems:\n- {{{item}{BINDING % role}}}"

    base, head = (
        scan(tmp_path / role, text(role)) for role in ("view", "cluster-admin")
    )

    assert gaps(base) == gaps(head) == []
    edge = "identity:sa:build:ci->boundary:rbac_cluster_role:cluster-admin"
    assert findings(base, head)[f"{edge}:crosses_boundary"]["severity"] in (
        "high",
        "critical",
    )
    assert blocked(base, head)


def test_item_of_a_typed_list_keeps_a_kind_of_its_own(tmp_path):
    item = f"{{{RBAC}, kind: ClusterRole, metadata: {{name: r}}, rules: []}}"
    graph = scan(tmp_path, f"{RBAC}\nkind: ClusterRoleBindingList\nitems: [{item}]")
    assert [node.id for node in graph.nodes] == ["boundary:rbac_cluster_role:r"]


def test_lists_in_lists_and_empty_lists(tmp_path):
    inner = f"{{apiVersion: v1, kind: List, items: [{{{TYPED}{BINDING % 'view'}}}]}}"
    graph = scan(
        tmp_path,
        f"apiVersion: v1\nkind: List\nitems: [{inner}, null]",
        "apiVersion: v1\nkind: List\nitems: null",
        "apiVersion: v1\nkind: PodList\nitems: []",
    )
    assert len(graph.edges) == 1 and gaps(graph) == []


def test_policy_of_another_project_in_a_list_is_a_gap(tmp_path):
    item = "{metadata: {name: x, namespace: shop}}"
    text = f"apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicyList\nitems: [{item}]"
    assert gaps(scan(tmp_path, text)) == [("k8s.resource_kind_unmodeled", "x")]


@pytest.mark.parametrize("items", ["{a: 1}", "text", "[text]", "[[]]"])
def test_malformed_items_end_the_scan(tmp_path, items):
    with pytest.raises(ValueError, match="a.yaml: invalid Kubernetes resource shape"):
        scan(tmp_path, f"apiVersion: v1\nkind: List\nitems: {items}")


def test_list_that_holds_itself_ends_the_scan(tmp_path):
    with pytest.raises(ValueError, match="a.yaml: invalid Kubernetes resource shape"):
        scan(tmp_path, "&l\napiVersion: v1\nkind: List\nitems: [*l]")


def test_kind_that_only_ends_in_list_is_left_alone(tmp_path):
    graph = scan(tmp_path, "apiVersion: example.com/v1\nkind: AllowList\nspec: {}")
    assert graph.nodes == [] and gaps(graph) == []
