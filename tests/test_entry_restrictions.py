"""What stands between the internet and a workload besides the load balancer:
address ranges, signing in, route matches and filters, TLS, and grants."""

import json
from pathlib import Path

import pytest
import yaml

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.artifacts import read_graph
from boundarydiff.model.boundary import Node, NodeType
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.parsers.source_ranges import ranges as source_ranges
from boundarydiff.policy.policy import check_policy
from boundarydiff.render.html import render_html
from boundarydiff.render.json import edge_to_dict, render_json
from boundarydiff.render.review import write_review

EXAMPLE = Path(__file__).parents[1] / "examples" / "policy.yaml"
ALB = "alb.ingress.kubernetes.io/"
GKE = "gke-l7-global-external-managed"


def scan(path, *docs, provider=None):
    path.mkdir(parents=True, exist_ok=True)
    (path / "a.yaml").write_text(yaml.safe_dump_all(docs), encoding="utf-8")
    return parse_k8s_manifests(str(path), provider=provider)


def manifest(api, kind, name, spec=None, namespace="shop", annotations=None):
    metadata = {"name": name, "namespace": namespace}
    if annotations is not None:
        metadata["annotations"] = annotations
    doc = {"apiVersion": api, "kind": kind, "metadata": metadata}
    return doc if spec is None else {**doc, "spec": spec}


def service(name="web", namespace="shop", annotations=None, **spec):
    spec = {"selector": {"app": name}, "ports": [{"port": 80}], **spec}
    return manifest("v1", "Service", name, spec, namespace, annotations)


def entry(graph, target="web", namespace="shop"):
    """The one relationship that leads into a Service."""
    (edge,) = [
        edge for edge in graph.edges if edge.to_node == f"workload:{namespace}:{target}"
    ]
    return edge


def reached(graph):
    exposure = entry(graph).exposure
    return exposure.state.value, exposure.basis


def gaps(graph):
    return [gap.code for gap in graph.coverage.gaps]


class Change:
    def __init__(self, base, head):
        self.diff = compute_diff(base, head)
        risk = assess_diff_risk(self.diff, head)
        self.found = {item["id"]: item for item in risk["findings"]}
        self.blocked = bool(check_policy(self.diff, str(EXAMPLE), risk))

    def calls(self):
        (item,) = [
            item
            for item in self.found.values()
            if item["id"].endswith(":web:calls") and item["kind"] == "edge"
        ]
        return item


def opens(base, head):
    """That a change of an entry is reported, and that undoing it is not a
    widening."""
    there, back = Change(base, head), Change(head, base)
    assert there.calls()["score"] == 7 and there.blocked
    assert (back.calls()["score"], back.calls()["signals"][1]) == (
        1,
        "access_not_widened",
    )
    assert not back.blocked
    assert there.calls()["signals"][0] == back.calls()["signals"][0]
    lost = [text for text in there.calls()["signals"] if "restrictions_rem" in text]
    gained = [text for text in back.calls()["signals"] if "restrictions_add" in text]
    assert [text.partition("=")[2] for text in lost] == [
        text.partition("=")[2] for text in gained
    ]
    return there.calls()


# Ingresses of the AWS Load Balancer Controller.


def ingress(**annotations):
    path = {"path": "/", "pathType": "Prefix"}
    path["backend"] = {"service": {"name": "web", "port": {"number": 80}}}
    return manifest(
        "networking.k8s.io/v1",
        "Ingress",
        "site",
        {
            "ingressClassName": "alb",
            "rules": [{"host": "a.example.com", "http": {"paths": [path]}}],
        },
        annotations={
            ALB + key.replace("_", "-"): value for key, value in annotations.items()
        },
    )


def ingress_class(**parameters):
    spec = {"controller": "ingress.k8s.aws/alb"}
    if parameters is not None:
        spec["parameters"] = {
            "apiGroup": "elbv2.k8s.aws",
            "kind": "IngressClassParams",
            "name": "p",
            **parameters,
        }
    doc = manifest("networking.k8s.io/v1", "IngressClass", "alb", spec)
    del doc["metadata"]["namespace"]
    return doc


def params(**spec):
    doc = manifest("elbv2.k8s.aws/v1beta1", "IngressClassParams", "p", spec)
    del doc["metadata"]["namespace"]
    return doc


def alb(path, *docs, **annotations):
    return scan(path, service(), ingress(**annotations), ingress_class(), *docs)


def test_scheme_of_the_class_parameters_decides(tmp_path):
    base = alb(tmp_path / "a", params(scheme="internal"), scheme="internet-facing")
    head = alb(tmp_path / "b", params(scheme="internet-facing"), scheme="internal")

    assert reached(base) == ("private", "ALB ingress scheme internal")
    assert reached(head) == ("public", "ALB ingress scheme internet-facing")
    assert gaps(base) == gaps(head) == []
    assert Change(base, head).blocked


def test_annotation_decides_where_the_class_parameters_leave_it(tmp_path):
    graph = alb(tmp_path, params(), scheme="internet-facing")
    assert reached(graph)[0] == "public"


@pytest.mark.parametrize(
    "docs",
    [
        [ingress_class()],
        [ingress_class(kind="Other"), params(scheme="internal")],
        [ingress_class(apiGroup="x"), params(scheme="internal")],
        [ingress_class(), params(scheme="internal"), params(scheme="internal", a=1)],
    ],
)
def test_class_parameters_that_are_not_known_establish_nothing(tmp_path, docs):
    graph = scan(tmp_path, service(), ingress(scheme="internal"), *docs)
    assert reached(graph)[0] == "unknown"
    assert "k8s.ingress_exposure_unknown" in gaps(graph)


@pytest.mark.parametrize(
    "docs",
    [
        [ingress_class(), params(prefixListsIDs="pl-1", scheme="internal")],
        [
            manifest(
                "networking.k8s.io/v1",
                "IngressClass",
                "alb",
                {"controller": "ingress.k8s.aws/alb", "parameters": "p"},
            )
        ],
    ],
)
def test_malformed_class_parameters_are_refused(tmp_path, docs):
    with pytest.raises(ValueError, match="a.yaml"):
        scan(tmp_path, service(), ingress(scheme="internal"), *docs)


def test_class_that_an_annotation_names_has_no_parameters(tmp_path):
    entry_point = ingress(scheme="internal")
    del entry_point["spec"]["ingressClassName"]
    entry_point["metadata"]["annotations"]["kubernetes.io/ingress.class"] = "alb"
    graph = scan(
        tmp_path,
        service(),
        entry_point,
        ingress_class(),
        params(scheme="internet-facing"),
    )
    assert reached(graph)[0] == "private"


FACING = "ALB ingress scheme internet-facing"


@pytest.mark.parametrize(
    ("of_class", "annotations", "state", "basis"),
    [
        ({}, {"inbound_cidrs": "198.51.100.0/24"}, "unknown", "198.51.100.0/24"),
        ({}, {"inbound_cidrs": "10.0.0.1/8, 10.0.0.0/8"}, "private", "10.0.0.0/8"),
        ({}, {"inbound_cidrs": "10.0.0.0/8, ::/0"}, "public", "10.0.0.0/8, ::/0"),
        ({}, {"inbound_cidrs": "office"}, "unknown", "ranges that cannot be read"),
        (
            {"inboundCIDRs": ["198.51.100.0/24"]},
            {"inbound_cidrs": "0.0.0.0/0"},
            "unknown",
            "198.51.100.0/24",
        ),
    ],
)
def test_ranges_limit_a_public_ingress(tmp_path, of_class, annotations, state, basis):
    graph = alb(tmp_path, params(**of_class), scheme="internet-facing", **annotations)
    assert reached(graph) == (state, f"{FACING}, limited to {basis}")
    # The manifest says who gets in, so nothing is missing from the scan.
    unread = "cannot be read" in basis
    assert gaps(graph) == (["k8s.ingress_exposure_unknown"] if unread else [])


def test_empty_range_annotation_limits_nothing(tmp_path):
    graph = alb(tmp_path, params(), scheme="internet-facing", inbound_cidrs=" ")
    assert reached(graph) == ("public", FACING)


def test_long_list_of_ranges_is_its_digest(tmp_path):
    blocks = ",".join(f"198.51.100.{number}/32" for number in range(21))
    graph = alb(tmp_path, params(), scheme="internet-facing", inbound_cidrs=blocks)
    assert "limited to 21 ranges (sha256:" in reached(graph)[1]


@pytest.mark.parametrize(
    ("of_class", "annotations", "state", "basis"),
    [
        ({"prefixListsIDs": ["pl-1"]}, {}, "unknown", f"{FACING}, prefix lists pl-1"),
        # As releases of the controller before 2.13 write it.
        ({"PrefixListsIDs": ["pl-1"]}, {}, "unknown", f"{FACING}, prefix lists pl-1"),
        (
            {},
            {"security_group_prefix_lists": "pl-2,pl-1"},
            "unknown",
            f"{FACING}, prefix lists pl-1, pl-2",
        ),
        (
            {},
            {"security_group_prefix_lists": "pl-1", "inbound_cidrs": "10.0.0.0/8"},
            "unknown",
            f"{FACING}, limited to 10.0.0.0/8, prefix lists pl-1",
        ),
        (
            {},
            {"security_group_prefix_lists": "pl-1", "inbound_cidrs": "0.0.0.0/0"},
            "public",
            f"{FACING}, limited to 0.0.0.0/0, prefix lists pl-1",
        ),
    ],
)
def test_prefix_lists_hold_addresses_that_are_not_known(
    tmp_path, of_class, annotations, state, basis
):
    graph = alb(tmp_path, params(**of_class), scheme="internet-facing", **annotations)
    assert reached(graph) == (state, basis)


@pytest.mark.parametrize("prefixes", [{}, {"security_group_prefix_lists": "pl-1"}])
def test_internal_ingress_stays_private_whatever_its_ranges(tmp_path, prefixes):
    ranges = {"scheme": "internal", "inbound_cidrs": "0.0.0.0/0", **prefixes}
    assert reached(alb(tmp_path, params(), **ranges))[0] == "private"


def test_removed_ranges_of_an_ingress_are_reported(tmp_path):
    base = alb(
        tmp_path / "a",
        params(),
        scheme="internet-facing",
        inbound_cidrs="198.51.100.0/24",
    )
    opens(base, alb(tmp_path / "b", params(), scheme="internet-facing"))


def test_security_groups_of_an_ingress_replace_its_ranges(tmp_path):
    base = alb(
        tmp_path / "a",
        params(),
        scheme="internet-facing",
        inbound_cidrs="198.51.100.0/24",
        security_groups="sg-2, sg-1",
    )
    assert reached(base) == ("public", FACING)
    assert entry(base).restrictions == ("security groups sg-1, sg-2",)
    opens(base, alb(tmp_path / "b", params(), scheme="internet-facing"))


@pytest.mark.parametrize("kind", ["oidc", "cognito"])
def test_removed_authentication_of_an_ingress_is_reported(tmp_path, kind):
    base = alb(tmp_path / "a", params(), scheme="internet-facing", auth_type=kind)
    assert entry(base).restrictions == (f"ALB authentication {kind}",)
    found = opens(base, alb(tmp_path / "b", params(), scheme="internet-facing"))
    assert "restrictions_removed=1" in found["signals"]


@pytest.mark.parametrize(
    ("of_service", "annotations"),
    [
        ({}, {"auth_type": "none"}),
        (
            {},
            {"auth_type": "oidc", "auth_on_unauthenticated_request": "allow"},
        ),
        # That of the Service outweighs that of the Ingress.
        ({ALB + "auth-type": "none"}, {"auth_type": "oidc"}),
    ],
)
def test_authentication_that_lets_everyone_through(tmp_path, of_service, annotations):
    graph = scan(
        tmp_path,
        service(annotations=of_service),
        ingress(scheme="internet-facing", **annotations),
        ingress_class(),
        params(),
    )
    assert entry(graph).restrictions == ()


def test_annotations_of_the_controller_mean_nothing_to_another(tmp_path):
    other = ingress_class()
    other["spec"]["controller"] = "k8s.io/ingress-nginx"
    graph = scan(tmp_path, service(), ingress(auth_type="oidc"), other)
    assert entry(graph).restrictions == ()


# Services.

RANGES = "service.beta.kubernetes.io/load-balancer-source-ranges"


def sources(graph):
    return {edge.from_node: edge.exposure.state.value for edge in graph.edges}


def test_ranges_in_the_annotation_of_a_service(tmp_path):
    def balancer(value=None, **spec):
        annotations = {} if value is None else {RANGES: value}
        return service(annotations=annotations, type="LoadBalancer", **spec)

    limited = scan(tmp_path / "a", balancer("198.51.100.0/24, 10.0.0.0/8"))
    assert sources(limited) == {
        "endpoint:cidr:198.51.100.0/24": "unknown",
        "endpoint:cidr:10.0.0.0/8": "private",
    }
    opened = scan(tmp_path / "b", balancer())
    assert Change(limited, opened).blocked

    # The field outweighs the annotation.
    both = balancer("0.0.0.0/0", loadBalancerSourceRanges=["10.0.0.0/8"])
    assert sources(scan(tmp_path / "c", both)) == {
        "endpoint:cidr:10.0.0.0/8": "private"
    }
    unread = scan(tmp_path / "d", balancer("office"))
    assert sources(unread) == {"endpoint:public": "unknown"}
    assert gaps(unread) == ["k8s.service_exposure_unknown"]


# Gateways.


def gateway(class_name=GKE, listeners=None, namespace="shop", **spec):
    listeners = [listener()] if listeners is None else listeners
    spec = {"gatewayClassName": class_name, "listeners": listeners, **spec}
    return manifest("gateway.networking.k8s.io/v1", "Gateway", "edge", spec, namespace)


def listener(protocol="HTTPS", port=443, source=None, **fields):
    found = {"name": f"l{port}", "port": port, "protocol": protocol, **fields}
    if source is not None:
        found["allowedRoutes"] = {"namespaces": source}
    return found


def route(kind="HTTPRoute", namespace="shop", target=None, weight=None, **rule):
    backend = {"name": "web", "port": 80, **(target or {})}
    if weight is not None:
        backend["weight"] = weight
    spec = {
        "parentRefs": [{"name": "edge", "namespace": "shop"}],
        "hostnames": ["www.example.com"],
        "rules": [{"backendRefs": [backend], **rule}],
    }
    return manifest("gateway.networking.k8s.io/v1", kind, "web", spec, namespace)


def gke(path, *docs):
    return scan(path, service(), *docs, provider="gke")


def with_class(path, controller, config, provider="aws", **fields):
    group, kind = config["apiVersion"].split("/")[0], config["kind"]
    ref = {"group": group, "kind": kind, "name": config["metadata"]["name"]}
    of_class = manifest(
        "gateway.networking.k8s.io/v1",
        "GatewayClass",
        "c",
        {
            "controllerName": controller,
            "parametersRef": {**ref, "namespace": "shop"},
        },
    )
    del of_class["metadata"]["namespace"]
    return scan(
        path,
        service(),
        of_class,
        gateway("c", **fields),
        route(),
        config,
        provider=provider,
    )


def aws(path, controller="gateway.k8s.aws/alb", **spec):
    config = manifest(
        "gateway.k8s.aws/v1beta1",
        "LoadBalancerConfiguration",
        "lb",
        {"scheme": "internet-facing", **spec},
    )
    return with_class(path, controller, config)


AWS = "AWS Load Balancer Controller scheme internet-facing"


@pytest.mark.parametrize(
    ("spec", "expected", "groups"),
    [
        (
            {"sourceRanges": ["203.0.113.0/24"]},
            ("unknown", f"{AWS}, limited to 203.0.113.0/24"),
            (),
        ),
        ({"sourceRanges": []}, ("unknown", f"{AWS}, limited to no address"), ()),
        (
            {"securityGroupPrefixes": ["pl-1"]},
            ("unknown", f"{AWS}, prefix lists pl-1"),
            (),
        ),
        (
            {"securityGroups": ["sg-1"], "sourceRanges": ["203.0.113.0/24"]},
            ("public", AWS),
            ("security groups sg-1",),
        ),
        # An ALB always has a security group.
        (
            {"disableSecurityGroup": True, "sourceRanges": ["203.0.113.0/24"]},
            ("unknown", f"{AWS}, limited to 203.0.113.0/24"),
            (),
        ),
    ],
)
def test_ranges_of_an_aws_gateway(tmp_path, spec, expected, groups):
    base, head = aws(tmp_path / "a", **spec), aws(tmp_path / "b")
    assert reached(base) == expected
    assert entry(base).restrictions == ("TLS Terminate", *groups)
    assert gaps(base) == []
    opens(base, head)


@pytest.mark.parametrize(
    ("of_class", "expected"),
    [
        ({"sourceRanges": ["10.0.0.0/8"]}, "10.0.0.0/8"),
        ({}, "203.0.113.0/24"),
        ({"mergingMode": "prefer-gateway", "sourceRanges": ["::/0"]}, "203.0.113.0/24"),
    ],
)
def test_ranges_of_an_aws_gateway_come_from_one_side(tmp_path, of_class, expected):
    def config(name, spec):
        return manifest(
            "gateway.k8s.aws/v1beta1", "LoadBalancerConfiguration", name, spec
        )

    own = config("own", {"sourceRanges": ["203.0.113.0/24"]})
    (tmp_path / "own.yaml").write_text(yaml.safe_dump(own), encoding="utf-8")
    ref = {"group": "gateway.k8s.aws", "name": "own"}
    graph = with_class(
        tmp_path,
        "gateway.k8s.aws/alb",
        config("lb", {"scheme": "internet-facing", **of_class}),
        infrastructure={"parametersRef": {**ref, "kind": "LoadBalancerConfiguration"}},
    )
    assert reached(graph)[1] == f"{AWS}, limited to {expected}"


@pytest.mark.parametrize("value", ["", {"10.0.0.0/8": 1}, [5], ["x"], 5])
def test_ranges_that_are_no_list_of_ranges(value):
    assert source_ranges(value).blocks is None


def test_network_load_balancer_without_a_security_group_takes_everyone(tmp_path):
    ranges = {"sourceRanges": ["203.0.113.0/24"]}
    controller = "gateway.k8s.aws/nlb"
    limited = aws(tmp_path / "a", controller, **ranges)
    assert reached(limited)[0] == "unknown"
    open_to_all = aws(tmp_path / "b", controller, disableSecurityGroup=True, **ranges)
    assert reached(open_to_all) == ("public", AWS)


def test_ranges_of_a_gateway_that_a_controller_gives_a_service(tmp_path):
    ranges = {"loadBalancerSourceRanges": ["203.0.113.0/24"]}

    def configured(path, number, service):
        api, kind, controller, spec = [
            (
                "gateway.envoyproxy.io/v1alpha1",
                "EnvoyProxy",
                "gateway.envoyproxy.io/gatewayclass-controller",
                {
                    "provider": {
                        "type": "Kubernetes",
                        "kubernetes": {"envoyService": service},
                    }
                },
            ),
            (
                "gateway.nginx.org/v1alpha2",
                "NginxProxy",
                "gateway.nginx.org/nginx-gateway-controller",
                {"kubernetes": {"service": service}},
            ),
            (
                "cilium.io/v2alpha1",
                "CiliumGatewayClassConfig",
                "io.cilium/gateway-controller",
                {"service": service},
            ),
        ][number]
        return with_class(path, controller, manifest(api, kind, "cfg", spec))

    for number in range(3):
        root = tmp_path / str(number)
        base = configured(root / "a", number, ranges)
        assert reached(base)[0] == "unknown"
        assert reached(base)[1].endswith(", limited to 203.0.113.0/24")
        assert gaps(base) == []
        opens(base, configured(root / "b", number, {}))

    # A list of addresses that are refused leaves the rest of the internet.
    refused = {**ranges, "loadBalancerSourceRangesPolicy": "Deny"}
    graph = configured(tmp_path / "deny", 2, refused)
    assert reached(graph)[0] == "public"
    assert "refuses source ranges 203.0.113.0/24" in entry(graph).restrictions
    opens(graph, configured(tmp_path / "none", 2, {}))


def test_ranges_of_a_merged_envoy_proxy(tmp_path):
    def proxy(name, service, **spec):
        kubernetes = {"kubernetes": {"envoyService": service}, "type": "Kubernetes"}
        spec = {"provider": kubernetes, **spec}
        return manifest("gateway.envoyproxy.io/v1alpha1", "EnvoyProxy", name, spec)

    for number, (own, expected) in enumerate(
        [(None, "10.0.0.0/8"), (["203.0.113.0/24"], "203.0.113.0/24")]
    ):
        of_gateway = {} if own is None else {"loadBalancerSourceRanges": own}
        of_class = {"loadBalancerSourceRanges": ["10.0.0.0/8"]}
        path = tmp_path / str(number)
        path.mkdir()
        extra = proxy("own", of_gateway, mergeType="StrategicMerge")
        (path / "own.yaml").write_text(yaml.safe_dump(extra), encoding="utf-8")
        ref = {"group": "gateway.envoyproxy.io", "kind": "EnvoyProxy", "name": "own"}
        graph = with_class(
            path,
            "gateway.envoyproxy.io/gatewayclass-controller",
            proxy("cfg", of_class),
            infrastructure={"parametersRef": ref},
        )
        # A release that does not merge takes that of the Gateway alone, so
        # the two have to agree.
        if own is None:
            assert reached(graph)[0] == "unknown"
            assert gaps(graph) == ["k8s.gateway_exposure_unknown"]
        else:
            assert reached(graph)[1].endswith(expected)


def test_range_annotation_of_a_gateway(tmp_path):
    config = manifest(
        "cilium.io/v2alpha1", "CiliumGatewayClassConfig", "cfg", {"service": {}}
    )
    graph = with_class(
        tmp_path,
        "io.cilium/gateway-controller",
        config,
        infrastructure={"annotations": {RANGES: "203.0.113.0/24"}},
    )
    assert reached(graph)[0] == "unknown"
    assert reached(graph)[1].endswith("limited to 203.0.113.0/24")


# Routes.

ADMIN = {"path": {"type": "PathPrefix", "value": "/admin"}}
KEY = {"name": "x-key", "value": "abc"}


def matches(*conditions):
    return {"matches": [{**ADMIN, **condition} for condition in conditions]}


EXTERNAL = {
    "type": "ExternalAuth",
    "externalAuth": {"protocol": "HTTP", "backendRef": {"name": "auth", "port": 80}},
}
EXTENSION = {
    "type": "ExtensionRef",
    "extensionRef": {"group": "traefik.io", "kind": "Middleware", "name": "basic"},
}


@pytest.mark.parametrize(
    ("before", "after", "text"),
    [
        (
            matches({"headers": [KEY]}),
            matches({}),
            "path /admin (PathPrefix) with header x-key is sha256:ba7816bf8f01",
        ),
        (
            matches({"queryParams": [KEY]}),
            matches({}),
            "path /admin (PathPrefix) with parameter x-key is sha256:ba7816bf8f01",
        ),
        (
            matches({"method": "GET"}),
            matches({}),
            "path /admin (PathPrefix) with method GET",
        ),
        (
            matches({"method": "GET", "headers": [KEY]}),
            matches({"method": "GET", "headers": [KEY]}, {}),
            "path /admin (PathPrefix) with header x-key is sha256:ba7816bf8f01 "
            "and method GET",
        ),
        ({"filters": [EXTERNAL]}, {}, "filter ExternalAuth by shop/auth:80"),
        (
            {"filters": [EXTENSION]},
            {},
            "filter ExtensionRef traefik.io/Middleware basic",
        ),
        (
            {"target": {"filters": [EXTENSION]}},
            {},
            "filter ExtensionRef traefik.io/Middleware basic",
        ),
        ({"filters": [{"type": "RequestRedirect"}]}, {}, "filter RequestRedirect"),
        ({"weight": 0}, {"weight": 1}, "weight 0"),
    ],
)
def test_restriction_of_a_route_that_is_removed(tmp_path, before, after, text):
    base = gke(tmp_path / "a", gateway(), route(**before))
    head = gke(tmp_path / "b", gateway(), route(**after))

    assert set(entry(base).restrictions) == {"TLS Terminate", text}
    assert entry(head).restrictions == ("TLS Terminate",)
    opens(base, head)


@pytest.mark.parametrize(
    ("before", "after"),
    [
        # Another value, another way of comparing, another alternative.
        ({"headers": [KEY]}, [{"headers": [{**KEY, "value": "abd"}]}]),
        ({"headers": [KEY]}, [{"headers": [{**KEY, "type": "RegularExpression"}]}]),
        ({"headers": [KEY]}, [{"headers": [KEY]}, {"method": "GET"}]),
        ({"method": "GET"}, [{"method": "POST"}]),
    ],
)
def test_restriction_of_a_route_that_differs_may_widen(tmp_path, before, after):
    base = gke(tmp_path / "a", gateway(), route(**matches(before)))
    head = gke(tmp_path / "b", gateway(), route(**matches(*after)))
    change = Change(base, head)
    assert change.calls()["score"] == 7 and change.blocked


def test_filters_that_let_every_request_pass_are_no_restriction(tmp_path):
    kinds = [
        "CORS",
        "RequestHeaderModifier",
        "ResponseHeaderModifier",
        "URLRewrite",
    ]
    filters = [{"type": kind} for kind in kinds]
    graph = gke(tmp_path, gateway(), route(filters=filters))
    assert entry(graph).restrictions == ("TLS Terminate",)


def test_headers_of_a_grpc_route(tmp_path):
    match = {"method": {"service": "s", "method": "m"}, "headers": [KEY]}
    # A GRPCRoute has no parameters.
    match["queryParams"] = [KEY]
    graph = gke(tmp_path, gateway(), route("GRPCRoute", matches=[match]))
    assert entry(graph).restrictions == (
        "TLS Terminate",
        "method s/m with header x-key is sha256:ba7816bf8f01",
    )


def test_filters_of_a_route_that_has_none_are_ignored(tmp_path):
    tcp = route("TCPRoute", filters=[EXTENSION], target={"filters": [EXTENSION]})
    graph = gke(tmp_path, gateway(listeners=[listener("TCP", 5432)]), tcp)
    assert entry(graph).restrictions == ()


# Listeners.

CA = {"caCertificateRefs": [{"kind": "ConfigMap", "name": "ca"}]}
CERTIFICATE = "client certificate of ca"


def test_listener_without_tls_is_reported(tmp_path):
    base = gke(tmp_path / "a", gateway(), route())
    head = gke(tmp_path / "b", gateway(listeners=[listener("HTTP", 80)]), route())
    beside = gke(
        tmp_path / "c", gateway(listeners=[listener(), listener("HTTP", 80)]), route()
    )
    assert entry(base).restrictions == ("TLS Terminate",)
    opens(base, head)
    opens(base, beside)


def test_client_certificates_are_those_of_https(tmp_path):
    tls = {"frontend": {"default": {"validation": CA}}}
    listeners = [listener("TLS", tls={"mode": "Terminate"})]
    graph = gke(tmp_path, gateway(listeners=listeners, tls=tls), route("TLSRoute"))
    assert entry(graph).restrictions == ("TLS Terminate",)


def test_tls_mode_is_told(tmp_path):
    listeners = [listener("TLS", tls={"mode": "Passthrough"})]
    graph = gke(tmp_path, gateway(listeners=listeners), route("TLSRoute"))
    assert entry(graph).restrictions == ("TLS Passthrough",)


@pytest.mark.parametrize(
    "fields",
    [
        {"tls": {"frontend": {"default": {"validation": CA}}}},
        {
            "tls": {
                "frontend": {
                    "default": {},
                    "perPort": [{"port": 443, "tls": {"validation": CA}}],
                }
            }
        },
        {"listeners": [listener(tls={"frontendValidation": CA})]},
    ],
)
def test_client_certificates_that_are_no_longer_required(tmp_path, fields):
    base = gke(tmp_path / "a", gateway(**fields), route())
    assert entry(base).restrictions == ("TLS Terminate", CERTIFICATE)
    opens(base, gke(tmp_path / "b", gateway(), route()))


@pytest.mark.parametrize(
    "frontend",
    [
        {"default": {"validation": {**CA, "mode": "AllowInsecureFallback"}}},
        {"default": {"validation": CA}, "perPort": [{"port": 443, "tls": {}}]},
        {"perPort": [{"port": 8443, "tls": {"validation": CA}}]},
    ],
)
def test_client_certificates_that_are_not_required(tmp_path, frontend):
    graph = gke(tmp_path, gateway(tls={"frontend": frontend}), route())
    assert entry(graph).restrictions == ("TLS Terminate",)


# References across namespaces.


def test_grant_that_lets_a_route_through_is_reported(tmp_path):
    docs = [
        service(namespace="pay"),
        gateway(),
        route(target={"namespace": "pay"}),
    ]
    grant = manifest(
        "gateway.networking.k8s.io/v1beta1",
        "ReferenceGrant",
        "g",
        {
            "from": [
                {
                    "group": "gateway.networking.k8s.io",
                    "kind": "HTTPRoute",
                    "namespace": "shop",
                }
            ],
            "to": [{"group": "", "kind": "Service"}],
        },
        "pay",
    )
    base = scan(tmp_path / "a", *docs, provider="gke")
    head = scan(tmp_path / "b", *docs, grant, provider="gke")

    assert "no ReferenceGrant" in entry(base, namespace="pay").restrictions
    opens(base, head)


# What a Gateway takes.

EDGE = "endpoint:gateway:shop:edge"


def node(graph, node_id=EDGE):
    (found,) = [node for node in graph.nodes if node.id == node_id]
    return found


def taking(path, source, class_name=GKE, **fields):
    return gke(path, gateway(class_name, [listener(source=source)], **fields))


def test_node_of_a_gateway(tmp_path):
    source = {"from": "Selector", "selector": {"matchLabels": {"team": "web"}}}
    graph = taking(tmp_path, source, allowedListeners={"namespaces": {"from": "Same"}})
    assert node(graph).type == NodeType.ENDPOINT
    assert node(graph).metadata == {
        "exposure": "public",
        "listeners": [
            {
                "hostname": "*",
                "port": "443",
                "protocol": "HTTPS",
                "routes_from": "selector team=web",
            }
        ],
        "listener_sets_from": "same",
    }
    # A Gateway that serves no route is no way in, and no gap.
    assert gaps(graph) == []


def test_gateway_that_takes_no_listener_set_does_not_say_so(tmp_path):
    assert "listener_sets_from" not in node(taking(tmp_path, None)).metadata


def test_selector_that_is_missing_takes_no_namespace(tmp_path):
    (record,) = node(taking(tmp_path, {"from": "Selector"})).metadata["listeners"]
    assert record["routes_from"] == "none"


def test_order_of_the_listeners_is_no_change(tmp_path):
    both = [listener(), listener("HTTP", 80)]
    base = gke(tmp_path / "a", gateway(listeners=both))
    head = gke(tmp_path / "b", gateway(listeners=both[::-1]))
    assert Change(base, head).found == {}


SAME, ALL, NONE = ({"from": source} for source in ("Same", "All", "None"))
TEAM = {"from": "Selector", "selector": {"matchLabels": {"team": "web"}}}
OPS = {"from": "Selector", "selector": {"matchLabels": {"team": "ops"}}}


@pytest.mark.parametrize(
    ("before", "after"),
    [(None, ALL), (SAME, TEAM), (TEAM, ALL), (TEAM, OPS), (NONE, ALL)],
)
def test_gateway_that_takes_routes_of_more_namespaces(tmp_path, before, after):
    base, head = taking(tmp_path / "a", before), taking(tmp_path / "b", after)
    change = Change(base, head)

    assert change.found[EDGE]["score"] == 6 and change.blocked
    assert "gateway_namespaces_widened" in change.found[EDGE]["signals"]

    back = Change(head, base)
    if after is not OPS:
        assert back.found[EDGE]["score"] == 1 and not back.blocked


def test_selector_that_stays_is_no_widening(tmp_path):
    held = listener(source=TEAM)
    base = gke(tmp_path / "a", gateway(listeners=[held]))
    head = gke(tmp_path / "b", gateway(listeners=[held, listener("HTTP", 80)]))
    assert Change(base, head).found[EDGE]["score"] == 1


def test_gateway_that_takes_more_listener_sets(tmp_path):
    def sets(path, source):
        return taking(path, None, allowedListeners={"namespaces": source})

    base, head = sets(tmp_path / "a", SAME), sets(tmp_path / "b", ALL)
    assert Change(base, head).found[EDGE]["score"] == 6
    assert Change(head, base).found[EDGE]["score"] == 1


@pytest.mark.parametrize(("class_name", "score"), [("gke-l7-rilb", 3), ("x", 3)])
def test_gateway_that_is_not_known_to_be_public_scores_less(
    tmp_path, class_name, score
):
    base = taking(tmp_path / "a", SAME, class_name)
    head = taking(tmp_path / "b", ALL, class_name)
    assert Change(base, head).found[EDGE]["score"] == score


def test_gateway_that_becomes_public(tmp_path):
    base = taking(tmp_path / "a", SAME, "gke-l7-rilb")
    head = taking(tmp_path / "b", SAME)
    found = Change(base, head).found[EDGE]
    assert found["score"] == 6 and "gateway_exposure_widened" in found["signals"]
    assert Change(head, base).found[EDGE]["score"] == 1


def test_new_gateway_is_an_endpoint(tmp_path):
    base = gke(tmp_path / "a")
    assert Change(base, taking(tmp_path / "b", SAME)).found[EDGE]["score"] == 3
    assert Change(base, taking(tmp_path / "c", ALL)).found[EDGE]["score"] == 6


def test_listener_set_takes_routes_as_a_gateway_does(tmp_path):
    def with_set(path, source, parent="edge"):
        spec = {
            "parentRef": {"name": parent},
            "listeners": [listener(source=source)],
        }
        extra = manifest("gateway.networking.k8s.io/v1", "ListenerSet", "more", spec)
        return gke(path, gateway(), extra)

    more = "endpoint:listener_set:shop:more"
    base, head = with_set(tmp_path / "a", SAME), with_set(tmp_path / "b", ALL)
    assert node(base, more).metadata["exposure"] == "public"
    assert Change(base, head).found[more]["score"] == 6
    # One whose Gateway is elsewhere is reached from somewhere unknown.
    absent = with_set(tmp_path / "c", ALL, "other")
    assert node(absent, more).metadata["exposure"] == "unknown"


@pytest.mark.parametrize(
    "metadata",
    [
        None,
        {"exposure": ["public"], "listeners": []},
        {"exposure": "private", "listeners": "x"},
        {"exposure": "private", "listeners": ["x"]},
        {"exposure": "private", "listeners": [{"routes_from": ["all"]}]},
        {"exposure": "private", "listeners": [], "listener_sets_from": 5},
    ],
)
def test_malformed_record_of_a_gateway_counts_as_open(tmp_path, metadata):
    base, head = taking(tmp_path / "a", SAME), taking(tmp_path / "b", SAME)
    node(base).metadata["exposure"] = "private"
    head.nodes = [Node(EDGE, NodeType.ENDPOINT, "edge", metadata)]
    assert Change(base, head).found[EDGE]["score"] >= 3
    # On the base side it cannot excuse what the head opens.
    if metadata is not None and isinstance(metadata["exposure"], str):
        opened = taking(tmp_path / "c", ALL)
        assert Change(head, opened).found[EDGE]["score"] == 6


@pytest.mark.parametrize(
    "change",
    [
        lambda metadata: metadata["listeners"][0].update(routes_from=["all"]),
        lambda metadata: metadata.update(listener_sets_from=5),
        lambda metadata: metadata.update(exposure=5),
    ],
)
def test_malformed_record_of_the_base_excuses_nothing(tmp_path, change):
    sets = {"allowedListeners": {"namespaces": ALL}}
    base = taking(tmp_path / "a", ALL, "x", **sets)
    head = taking(tmp_path / "b", ALL, "x", **sets)
    change(node(base).metadata)
    assert Change(base, head).found[EDGE]["score"] == 3


# Artifacts.


def test_restrictions_are_written_and_read(tmp_path):
    graph = gke(tmp_path / "a", gateway(), route(filters=[EXTENSION]))
    expected = ("TLS Terminate", "filter ExtensionRef traefik.io/Middleware basic")
    render_json(graph, str(tmp_path))
    render_html(graph, str(tmp_path))

    assert entry(read_graph(tmp_path / "boundaries.json")).restrictions == expected
    page = (tmp_path / "boundaries.html").read_text(encoding="utf-8")
    assert f"<li>Restriction: {expected[1]}</li>" in page


def test_relationship_without_a_restriction_has_no_field(tmp_path):
    graph = scan(tmp_path, service(type="NodePort"))
    assert all("restrictions" not in edge_to_dict(edge) for edge in graph.edges)


@pytest.mark.parametrize("value", ["TLS", [5], {"a": 1}])
def test_malformed_restrictions_of_an_artifact_are_refused(tmp_path, value):
    graph = gke(tmp_path / "a", gateway(), route())
    render_json(graph, str(tmp_path))
    path = tmp_path / "boundaries.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["edges"][0]["restrictions"] = value
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="restrictions"):
        read_graph(path)


def test_review_names_the_restriction_that_is_gone(tmp_path):
    base = gke(tmp_path / "a", gateway(), route(filters=[EXTENSION]))
    head = gke(tmp_path / "b", gateway(), route())
    diff = compute_diff(base, head)
    write_review(tmp_path / "r.md", diff, assess_diff_risk(diff, head))
    text = (tmp_path / "r.md").read_text(encoding="utf-8")
    assert text.count("Restriction: filter ExtensionRef") == 1


def test_unread_ranges_of_a_gateway_are_a_gap(tmp_path):
    graph = aws(tmp_path, sourceRanges=["office"])
    assert reached(graph)[0] == "unknown"
    assert gaps(graph) == ["k8s.gateway_exposure_unknown"]
