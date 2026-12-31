"""Where a Gateway is reached from, for the providers other than GKE.

A wrong private is the dangerous error. Exposure is established only for the
provider the scan is told of, from what its controller documents, and only
when every manifest the decision rests on is in the scan.
"""

import json

import pytest
import yaml
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.parsers.k8s import parse_k8s_manifests

GROUP = "gateway.networking.k8s.io"
API = f"{GROUP}/v1"
AWS_GROUP = "gateway.k8s.aws"
ALB = "gateway.k8s.aws/alb"
NLB = "gateway.k8s.aws/nlb"
AZURE = "alb.networking.azure.io/alb-controller"
EXPOSURE_GAP = ("k8s.gateway_exposure_unknown", "edge")
UNKNOWN = ("unknown", "Gateway class or address scope not established")
DEFAULT = ("private", "AWS Load Balancer Controller default scheme internal")
INTERNAL = ("private", "AWS Load Balancer Controller scheme internal")
FACING = ("public", "AWS Load Balancer Controller scheme internet-facing")
UNSET = object()


def _service():
    return {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "web", "namespace": "shop"},
        "spec": {"selector": {"app": "web"}, "ports": [{"port": 80}]},
    }


def _class(name="aws", controller=ALB, parameters=UNSET):
    spec = {"controllerName": controller}
    if parameters is not UNSET:
        spec["parametersRef"] = parameters
    return {
        "apiVersion": API,
        "kind": "GatewayClass",
        "metadata": {"name": name},
        "spec": spec,
    }


def _ref(name, namespace=UNSET):
    ref = {"group": AWS_GROUP, "kind": "LoadBalancerConfiguration", "name": name}
    if namespace is not UNSET:
        ref["namespace"] = namespace
    return ref


def _config(name, scheme=UNSET, namespace="shop", merging=UNSET, api=f"{AWS_GROUP}/v1"):
    spec = {}
    if scheme is not UNSET:
        spec["scheme"] = scheme
    if merging is not UNSET:
        spec["mergingMode"] = merging
    return {
        "apiVersion": api,
        "kind": "LoadBalancerConfiguration",
        "metadata": {"name": name, "namespace": namespace},
        "spec": spec,
    }


def _gateway(class_name="aws", parameters=UNSET, addresses=UNSET):
    spec = {
        "gatewayClassName": class_name,
        "listeners": [{"name": "http", "port": 80, "protocol": "HTTP"}],
    }
    if parameters is not UNSET:
        spec["infrastructure"] = {"parametersRef": parameters}
    if addresses is not UNSET:
        spec["addresses"] = addresses
    return {
        "apiVersion": API,
        "kind": "Gateway",
        "metadata": {"name": "edge", "namespace": "shop"},
        "spec": spec,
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
    assert graph.coverage.status == "complete"
    return True


def _not_established(graph):
    assert _exposure(graph) == UNKNOWN
    assert _gaps(graph) == [EXPOSURE_GAP]
    return True


# AWS Load Balancer Controller


@pytest.mark.parametrize("controller", [ALB, NLB])
def test_aws_load_balancer_is_internal_unless_a_configuration_says_otherwise(
    tmp_path, controller
):
    graph = _scan(tmp_path, _class(controller=controller), _gateway())

    assert _established(graph, DEFAULT)


@pytest.mark.parametrize(
    ("scheme", "expected"),
    [
        ("internal", INTERNAL),
        ("internet-facing", FACING),
        (UNSET, DEFAULT),
        (None, DEFAULT),
    ],
)
def test_configuration_of_the_gateway_sets_the_scheme(tmp_path, scheme, expected):
    graph = _scan(
        tmp_path,
        _class(),
        _gateway(parameters=_ref("lb")),
        _config("lb", scheme),
    )

    assert _established(graph, expected)


@pytest.mark.parametrize(
    ("scheme", "expected"),
    [("internal", INTERNAL), ("internet-facing", FACING), (UNSET, DEFAULT)],
)
def test_configuration_of_the_class_sets_the_scheme(tmp_path, scheme, expected):
    graph = _scan(
        tmp_path,
        _class(parameters=_ref("lb", "infra")),
        _gateway(),
        _config("lb", scheme, namespace="infra"),
    )

    assert _established(graph, expected)


@pytest.mark.parametrize(
    ("of_class", "of_gateway", "merging", "expected"),
    [
        # The class wins a conflict unless its configuration says otherwise.
        ("internal", "internet-facing", UNSET, INTERNAL),
        ("internet-facing", "internal", UNSET, FACING),
        ("internal", "internet-facing", None, INTERNAL),
        ("internal", "internet-facing", "prefer-gateway-class", INTERNAL),
        ("internal", "internet-facing", "prefer-gateway", FACING),
        ("internet-facing", "internal", "prefer-gateway", INTERNAL),
        # A side that sets no scheme is no conflict.
        (UNSET, "internet-facing", UNSET, FACING),
        (UNSET, "internet-facing", "prefer-gateway-class", FACING),
        ("internet-facing", UNSET, "prefer-gateway", FACING),
        (UNSET, UNSET, "prefer-gateway", DEFAULT),
    ],
)
def test_configurations_of_class_and_gateway_are_merged(
    tmp_path, of_class, of_gateway, merging, expected
):
    graph = _scan(
        tmp_path,
        _class(parameters=_ref("of-class", "infra")),
        _gateway(parameters=_ref("of-gateway")),
        _config("of-class", of_class, namespace="infra", merging=merging),
        _config("of-gateway", of_gateway),
    )

    assert _established(graph, expected)


def test_merging_mode_is_read_from_the_configuration_of_the_class_alone(tmp_path):
    graph = _scan(
        tmp_path,
        _class(parameters=_ref("of-class", "infra")),
        _gateway(parameters=_ref("of-gateway")),
        _config("of-class", "internal", namespace="infra"),
        _config("of-gateway", "internet-facing", merging="prefer-gateway"),
    )

    assert _established(graph, INTERNAL)


@pytest.mark.parametrize("provider", [None, "gke", "azure"])
def test_aws_class_establishes_nothing_for_another_cluster(tmp_path, provider):
    graph = _scan(tmp_path, _class(), _gateway(), provider=provider)

    assert _not_established(graph)


def test_class_that_is_not_in_the_scan_establishes_nothing(tmp_path):
    """A class name does not say which controller serves it."""
    graph = _scan(
        tmp_path,
        _class("other"),
        _gateway(parameters=_ref("lb")),
        _config("lb", "internal"),
    )

    assert _not_established(graph)


@pytest.mark.parametrize(
    "controller",
    [
        "example.invalid/alb",
        "gateway.k8s.aws/alb-other",
        "gateway.k8s.aws",
        "GATEWAY.K8S.AWS/ALB",
        "",
        None,
        ["gateway.k8s.aws/alb"],
    ],
)
def test_class_of_another_controller_establishes_nothing(tmp_path, controller):
    graph = _scan(tmp_path, _class(controller=controller), _gateway())

    assert _not_established(graph)


def test_class_declared_twice_alike_decides(tmp_path):
    graph = _scan(tmp_path, _class(), _class(), _gateway())

    assert _exposure(graph) == DEFAULT
    assert _gaps(graph) == [("k8s.node_id_collision", "GatewayClass aws")]


@pytest.mark.parametrize(
    "other",
    [
        {"controller": "example.invalid/alb"},
        {"controller": NLB},
        {"parameters": _ref("lb", "shop")},
    ],
)
def test_class_declared_twice_differently_establishes_nothing(tmp_path, other):
    for order, classes in enumerate(
        ([_class(), _class(**other)], [_class(**other), _class()])
    ):
        graph = _scan(
            tmp_path / str(order), *classes, _gateway(), _config("lb", "internal")
        )

        assert _exposure(graph) == UNKNOWN
        assert _gaps(graph) == [
            EXPOSURE_GAP,
            ("k8s.node_id_collision", "GatewayClass aws"),
        ]


@pytest.mark.parametrize(
    ("of_class", "of_gateway", "configs"),
    [
        # A configuration that is referenced and is not in the scan.
        (UNSET, _ref("lb"), []),
        (_ref("lb", "infra"), UNSET, []),
        (_ref("lb", "infra"), _ref("mine"), [_config("mine", "internal")]),
        (_ref("lb", "infra"), _ref("mine"), [_config("lb", "internal", "infra")]),
        # One of the same name in another namespace is another one.
        (UNSET, _ref("lb"), [_config("lb", "internal", "infra")]),
        (_ref("lb", "infra"), UNSET, [_config("lb", "internal", "shop")]),
        # The reference of a class needs its namespace.
        (_ref("lb"), UNSET, [_config("lb", "internal", "shop")]),
        (_ref("lb", None), UNSET, [_config("lb", "internal", "shop")]),
        (_ref("lb", ""), UNSET, [_config("lb", "internal", "shop")]),
        # The reference of a Gateway is to its own namespace, whatever it says.
        (UNSET, _ref("lb", "infra"), [_config("lb", "internal", "infra")]),
    ],
)
def test_configuration_that_cannot_be_resolved_establishes_nothing(
    tmp_path, of_class, of_gateway, configs
):
    graph = _scan(
        tmp_path,
        _class(parameters=of_class),
        _gateway(parameters=of_gateway),
        *configs,
    )

    assert _not_established(graph)


@pytest.mark.parametrize(
    "reference",
    [
        {"group": "example.invalid", "kind": "LoadBalancerConfiguration", "name": "lb"},
        {"group": AWS_GROUP, "kind": "TargetGroupConfiguration", "name": "lb"},
        {"group": "", "kind": "ConfigMap", "name": "lb"},
        {"kind": "LoadBalancerConfiguration", "name": "lb"},
        {"group": AWS_GROUP, "name": "lb"},
        {"group": AWS_GROUP, "kind": "LoadBalancerConfiguration"},
        {"group": AWS_GROUP, "kind": "LoadBalancerConfiguration", "name": ""},
        {},
    ],
)
@pytest.mark.parametrize("holder", ["class", "gateway"])
def test_parameters_that_are_no_load_balancer_configuration_establish_nothing(
    tmp_path, holder, reference
):
    reference = dict(reference)
    if holder == "class":
        reference["namespace"] = "shop"
        docs = [_class(parameters=reference), _gateway()]
    else:
        docs = [_class(), _gateway(parameters=reference)]

    graph = _scan(tmp_path, *docs, _config("lb", "internal"))

    assert _not_established(graph)


@pytest.mark.parametrize(
    "scheme",
    ["public", "Internal", "internal ", "INTERNET-FACING", "", 1, ["internal"]],
)
@pytest.mark.parametrize("holder", ["class", "gateway"])
def test_scheme_that_the_controller_does_not_define_establishes_nothing(
    tmp_path, holder, scheme
):
    if holder == "class":
        docs = [_class(parameters=_ref("lb", "shop")), _gateway()]
    else:
        docs = [_class(), _gateway(parameters=_ref("lb"))]

    graph = _scan(tmp_path, *docs, _config("lb", scheme))

    assert _not_established(graph)


@pytest.mark.parametrize("merging", ["prefer-both", "Prefer-Gateway", "", 1])
def test_merging_mode_that_the_controller_does_not_define_establishes_nothing(
    tmp_path, merging
):
    graph = _scan(
        tmp_path,
        _class(parameters=_ref("of-class", "infra")),
        _gateway(parameters=_ref("of-gateway")),
        _config("of-class", "internal", namespace="infra", merging=merging),
        _config("of-gateway", "internal"),
    )

    assert _not_established(graph)


def test_configuration_declared_twice_alike_decides(tmp_path):
    graph = _scan(
        tmp_path,
        _class(),
        _gateway(parameters=_ref("lb")),
        _config("lb", "internal"),
        _config("lb", "internal"),
    )

    assert _exposure(graph) == INTERNAL
    assert _gaps(graph) == [
        ("k8s.node_id_collision", "LoadBalancerConfiguration shop/lb")
    ]


@pytest.mark.parametrize(
    "schemes", [("internal", "internet-facing"), ("internet-facing", "internal")]
)
def test_configuration_declared_twice_differently_establishes_nothing(
    tmp_path, schemes
):
    graph = _scan(
        tmp_path,
        _class(),
        _gateway(parameters=_ref("lb")),
        *(_config("lb", scheme) for scheme in schemes),
    )

    assert _exposure(graph) == UNKNOWN
    assert _gaps(graph) == [
        EXPOSURE_GAP,
        ("k8s.node_id_collision", "LoadBalancerConfiguration shop/lb"),
    ]


@pytest.mark.parametrize("api", ["example.invalid/v1", "v1", None])
def test_load_balancer_configuration_of_another_group_is_not_read(tmp_path, api):
    """A kind of another project of the same name. It is no way in, so no gap."""
    other = _config("lb", "internal", api=api)
    if api is None:
        del other["apiVersion"]

    graph = _scan(tmp_path, _class(), _gateway(parameters=_ref("lb")), other)

    assert _not_established(graph)


def test_load_balancer_configuration_alone_adds_nothing(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "app.yaml").write_text(
        yaml.safe_dump(_config("lb", "internet-facing")), encoding="utf-8"
    )

    graph = parse_k8s_manifests(str(tmp_path), provider="aws")

    assert graph.nodes == [] and graph.edges == []
    assert graph.coverage.gaps == ()
    assert graph.coverage.inputs == ("app.yaml",)


@pytest.mark.parametrize("version", ["v1", "v1beta1"])
def test_load_balancer_configuration_is_read_in_any_version_of_its_group(
    tmp_path, version
):
    graph = _scan(
        tmp_path,
        _class(),
        _gateway(parameters=_ref("lb")),
        _config("lb", "internet-facing", api=f"{AWS_GROUP}/{version}"),
    )

    assert _established(graph, FACING)


@pytest.mark.parametrize(
    "docs",
    [
        [_class(parameters="lb"), _gateway()],
        [_class(parameters=["lb"]), _gateway()],
        [_class(), _gateway(parameters="lb")],
        [
            _class(),
            {**_gateway(), "spec": {**_gateway()["spec"], "infrastructure": "lb"}},
        ],
        [_class(), _gateway(), {**_config("lb"), "spec": "internal"}],
    ],
)
def test_parameters_of_an_invalid_shape_are_rejected(tmp_path, docs):
    with pytest.raises(ValueError, match="app.yaml"):
        _scan(tmp_path, *docs)


def test_internal_aws_gateway_is_a_complete_scan_when_the_provider_is_given(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    docs = [
        _service(),
        _route(),
        _class(parameters=_ref("lb", "infra")),
        _gateway(),
        _config("lb", "internal", namespace="infra"),
    ]
    (source / "app.yaml").write_text(yaml.safe_dump_all(docs), encoding="utf-8")

    def scan(*arguments):
        out = tmp_path / f"out{len(arguments)}"
        result = CliRunner().invoke(
            app,
            ["scan", "--path", str(source), "--out", str(out), "--require-complete"]
            + list(arguments),
        )
        snapshot = json.loads((out / "boundaries.json").read_text(encoding="utf-8"))
        return (
            result.exit_code,
            snapshot["coverage"]["status"],
            [edge["exposure"]["state"] for edge in snapshot["edges"]],
        )

    assert scan("--kubernetes-provider", "aws") == (0, "complete", ["private"])
    assert scan() == (1, "incomplete", ["unknown"])


# Azure Application Gateway for Containers


@pytest.mark.parametrize(
    ("class_name", "state"),
    [("azure-alb-external", "public"), ("azure-alb-internal", "private")],
)
@pytest.mark.parametrize("with_class", [False, True])
def test_azure_class_establishes_exposure_for_an_azure_cluster(
    tmp_path, class_name, state, with_class
):
    docs = [_gateway(class_name)]
    if with_class:
        docs.append(_class(class_name, AZURE))

    graph = _scan(tmp_path, *docs, provider="azure")

    assert _established(
        graph, (state, f"Application Gateway for Containers class {class_name}")
    )


@pytest.mark.parametrize("provider", [None, "aws", "gke"])
@pytest.mark.parametrize("class_name", ["azure-alb-external", "azure-alb-internal"])
def test_azure_class_establishes_nothing_for_another_cluster(
    tmp_path, provider, class_name
):
    graph = _scan(tmp_path, _gateway(class_name), provider=provider)

    assert _not_established(graph)


@pytest.mark.parametrize(
    "class_name",
    [
        "azure-alb",
        "azure-alb-internal-2",
        "my-azure-alb-internal",
        "AZURE-ALB-INTERNAL",
        "azure-alb-private",
        "internal",
        "",
        None,
    ],
)
def test_azure_class_that_is_not_documented_keeps_the_gap(tmp_path, class_name):
    graph = _scan(tmp_path, _gateway(class_name), provider="azure")

    assert _not_established(graph)


@pytest.mark.parametrize(
    "controller", ["example.invalid/alb-controller", ALB, "", None]
)
@pytest.mark.parametrize("class_name", ["azure-alb-external", "azure-alb-internal"])
def test_azure_class_in_the_scan_must_belong_to_the_alb_controller(
    tmp_path, class_name, controller
):
    graph = _scan(
        tmp_path, _gateway(class_name), _class(class_name, controller), provider="azure"
    )

    assert _not_established(graph)


def test_internal_azure_class_with_a_frontend_of_its_own_establishes_nothing(tmp_path):
    """The frontend was made outside the cluster, and the class did not make it."""
    addresses = [{"type": "alb.networking.azure.io/alb-frontend", "value": "frontend"}]

    graph = _scan(
        tmp_path, _gateway("azure-alb-internal", addresses=addresses), provider="azure"
    )

    assert _not_established(graph)


@pytest.mark.parametrize("addresses", [[], None])
def test_internal_azure_class_without_an_address_decides(tmp_path, addresses):
    graph = _scan(
        tmp_path, _gateway("azure-alb-internal", addresses=addresses), provider="azure"
    )

    assert _exposure(graph)[0] == "private"


def test_external_azure_class_with_a_frontend_of_its_own_is_public(tmp_path):
    addresses = [{"type": "alb.networking.azure.io/alb-frontend", "value": "frontend"}]

    graph = _scan(
        tmp_path, _gateway("azure-alb-external", addresses=addresses), provider="azure"
    )

    assert _exposure(graph)[0] == "public"


# GKE


def test_mesh_load_balancer_class_of_gke_is_public(tmp_path):
    graph = _scan(tmp_path, _gateway("asm-l7-gxlb"), provider="gke")

    assert _established(graph, ("public", "GKE Gateway class asm-l7-gxlb"))


def test_mesh_class_of_gke_establishes_nothing(tmp_path):
    graph = _scan(tmp_path, _gateway("gke-td"), provider="gke")

    assert _not_established(graph)


# Shapes and parents


@pytest.mark.parametrize("provider", ["aws", "azure", "gke"])
@pytest.mark.parametrize("class_name", [["gke-l7-rilb"], {"name": "aws"}, 7])
def test_class_name_that_is_not_text_establishes_nothing(
    tmp_path, provider, class_name
):
    graph = _scan(tmp_path, _class(), _gateway(class_name), provider=provider)

    assert _not_established(graph)


def test_invalid_parameters_of_a_class_name_its_manifest(tmp_path):
    """Also when no Gateway of the scan uses the class."""
    (tmp_path / "class.yaml").write_text(
        yaml.safe_dump(_class("other", parameters="lb")), encoding="utf-8"
    )
    (tmp_path / "gateway.yaml").write_text(
        yaml.safe_dump_all([_service(), _route(), _class(), _gateway()]),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="class.yaml"):
        parse_k8s_manifests(str(tmp_path), provider="aws")


def test_listener_set_has_the_exposure_of_its_gateway(tmp_path):
    """The configuration of the Gateway is in the namespace of the Gateway,
    not in that of the ListenerSet the route names."""
    gateway = _gateway(parameters=_ref("lb"))
    gateway["spec"]["allowedListeners"] = {"namespaces": {"from": "All"}}
    listener_set = {
        "apiVersion": API,
        "kind": "ListenerSet",
        "metadata": {"name": "extra", "namespace": "team"},
        "spec": {
            "parentRef": {"name": "edge", "namespace": "shop"},
            "listeners": [
                {
                    "name": "app",
                    "port": 80,
                    "protocol": "HTTP",
                    "allowedRoutes": {"namespaces": {"from": "All"}},
                }
            ],
        },
    }
    route = _route()
    route["spec"]["parentRefs"] = [
        {"group": GROUP, "kind": "ListenerSet", "name": "extra", "namespace": "team"}
    ]
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "app.yaml").write_text(
        yaml.safe_dump_all(
            [
                _service(),
                route,
                _class(),
                gateway,
                listener_set,
                _config("lb", "internet-facing"),
                _config("lb", "internal", namespace="team"),
            ]
        ),
        encoding="utf-8",
    )

    graph = parse_k8s_manifests(str(tmp_path), provider="aws")

    assert _established(graph, FACING)
