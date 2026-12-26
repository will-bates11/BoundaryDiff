"""Gateway API routes, read like Ingress rules.

A hostname of a route is an endpoint, and a Service backend is a call to it.
A TCPRoute or UDPRoute has no hostname and takes those of its listeners.

A route is served by the listeners of its parent that allow it, by its
namespace, its kind, and its hostnames, as the API defines. The parent is a
Gateway, or a ListenerSet that a Gateway allows. A route that no listener
allows adds nothing. Where the scan cannot tell, because the labels of a
namespace are not in it, the route is served, with a gap.

Whether an endpoint can be reached from the internet depends on the
controller behind the class of the Gateway. It is established only where the
controller documents what decides it, the scan is told the provider of the
cluster, and every manifest the decision rests on is in the scan. Otherwise
the exposure of the call is unknown and the Gateway is a coverage gap. A
wrong private is the dangerous error, so nothing is inferred from a name
that only looks like one.

A route that asks for default Gateways is claimed by the Gateways of the
scan that are one, under the same listener rules.

A reference that the scan cannot confirm, to a Gateway, a Service, or across
namespaces without a ReferenceGrant, is still a call, with a gap.
"""

from dataclasses import dataclass, field
from typing import Any, Callable

from boundarydiff.model.boundary import (
    Edge,
    EdgeType,
    Evidence,
    Exposure,
    ExposureState,
    NetworkRule,
)
from boundarydiff.model.coverage import CoverageGap
from boundarydiff.parsers.network_policy import NAMESPACE_NAME_LABEL
from boundarydiff.parsers.network_policy import _matches as selector_matches
from boundarydiff.parsers.service_exposure import PROVIDERS
from boundarydiff.parsers.service_exposure import _declared as declared_schemes
from boundarydiff.parsers.service_exposure import (
    _load_balancer_scheme as load_balancer_scheme,
)

GATEWAY_GROUP = "gateway.networking.k8s.io"
HTTP_KINDS = frozenset({"GRPCRoute", "HTTPRoute"})
# Routes of a transport that has no hostname.
HOSTLESS_KINDS = frozenset({"TCPRoute", "UDPRoute"})
ROUTE_KINDS = HTTP_KINDS | HOSTLESS_KINDS | {"TLSRoute"}
EXPOSURE_UNKNOWN = "Gateway class or address scope not established"
GATEWAY_ABSENT = "Route parent Gateway is absent from the scan input"
LISTENER_SET_ABSENT = "Route parent ListenerSet is absent from the scan input"
LISTENER_SET_GATEWAY_ABSENT = "ListenerSet parent Gateway is absent from the scan input"
ATTACHMENT_UNRESOLVED = (
    "Gateway listener selects namespaces by label and the labels of the "
    "route namespace are not in the scan input"
)
LISTENER_SET_UNRESOLVED = (
    "Gateway selects the namespaces of its ListenerSets by label and the "
    "labels of the ListenerSet namespace are not in the scan input"
)
DEFAULT_GATEWAYS_ABSENT = (
    "Route asks for default Gateways and the scan input holds none"
)
DEFAULT_SCOPE_UNKNOWN = (
    "Route asks for default Gateways of a scope that is not evaluated"
)
# The route kinds that a listener of each protocol of the API takes when it
# lists none. A TLSRoute needs a TLS listener, and a TCPRoute also forwards
# what a TLS listener terminates. Any other protocol belongs to an
# implementation and is not ruled out.
PROTOCOL_KINDS = {
    "HTTP": HTTP_KINDS,
    "HTTPS": HTTP_KINDS,
    "TLS": frozenset({"TCPRoute", "TLSRoute"}),
    "TCP": frozenset({"TCPRoute"}),
    "UDP": frozenset({"UDPRoute"}),
}
# The controller of the Gateway classes that GKE installs, and where the load
# balancer of each class is reached from, as the GKE documentation of its
# GatewayClass capabilities describes them: an internal class is reached from
# the VPC network and the networks connected to it, an external one from the
# internet. The class fixes the load balancer, so nothing on the Gateway
# changes it. asm-l7-gxlb is a global external load balancer built on Cloud
# Service Mesh. The documentation does not name its controller: if it is
# another one, a scan that holds its GatewayClass keeps the exposure unknown.
# gke-td, the mesh class, is left out: the documentation does not say where
# it is reached from.
GKE_CONTROLLER = "networking.gke.io/gateway"
GKE_CLASSES = {
    "gke-l7-rilb": ExposureState.PRIVATE,
    "gke-l7-rilb-mc": ExposureState.PRIVATE,
    "gke-l7-cross-regional-internal-managed-mc": ExposureState.PRIVATE,
    "gke-l7-global-external-managed": ExposureState.PUBLIC,
    "gke-l7-global-external-managed-mc": ExposureState.PUBLIC,
    "gke-l7-regional-external-managed": ExposureState.PUBLIC,
    "gke-l7-regional-external-managed-mc": ExposureState.PUBLIC,
    "gke-l7-gxlb": ExposureState.PUBLIC,
    "gke-l7-gxlb-mc": ExposureState.PUBLIC,
    "asm-l7-gxlb": ExposureState.PUBLIC,
}
# Azure Application Gateway for Containers. Its documentation of private
# ingress says that the gateway class decides whether the ALB Controller
# creates a public frontend or a private one, which has no public IP address
# and is reached only through approved private endpoints.
AZURE_CONTROLLER = "alb.networking.azure.io/alb-controller"
AZURE_CLASSES = {
    "azure-alb-external": ExposureState.PUBLIC,
    "azure-alb-internal": ExposureState.PRIVATE,
}
# The AWS Load Balancer Controller. Its Gateway API documentation says that
# the scheme of the load balancer is the scheme field of a
# LoadBalancerConfiguration, that it defaults to internal, that the
# configuration is referenced from the GatewayClass, the Gateway, or both,
# and that the mergingMode of the configuration of the class says which of
# the two wins a conflict, the class by default. A class has any name, so the
# controller is known only from the GatewayClass.
AWS_GROUP = "gateway.k8s.aws"
AWS_CONFIGURATION = "LoadBalancerConfiguration"
AWS_CONTROLLERS = frozenset({"gateway.k8s.aws/alb", "gateway.k8s.aws/nlb"})
AWS_SCHEMES = {
    "internal": ExposureState.PRIVATE,
    "internet-facing": ExposureState.PUBLIC,
}
# Controllers that run in the cluster and create a Service of type
# LoadBalancer for each Gateway, with the annotations of
# spec.infrastructure.annotations on it. The cloud provider then creates the
# load balancer that those annotations ask for, as it does for a Service in
# the scan. Read from the source of each controller:
#   Istio, pilot/pkg/config/kube/gatewaycommon: the default Service type of
#     the class is LoadBalancer, the networking.istio.io/service-type
#     annotation of the Gateway overrides it, an address makes the Gateway
#     use a Service made by hand or a fixed IP, and a ConfigMap, named by
#     spec.infrastructure.parametersRef or labeled as the defaults of the
#     class, patches the Service.
#   Envoy Gateway, internal/gatewayapi and internal/infrastructure: the
#     Service type defaults to LoadBalancer, an EnvoyProxy named by the
#     parametersRef of the GatewayClass or the Gateway configures the
#     Service, and addresses become its external IPs.
#   Cilium, operator/pkg/model: the Service type defaults to LoadBalancer,
#     and a CiliumGatewayClassConfig named by the GatewayClass changes it.
# Each also has settings of its installation that no manifest of a Gateway
# shows, such as the host network mode of Cilium. The scan takes the
# controller to run with the defaults of its installation, so private is
# established only by an annotation that the Gateway itself carries.
# NGINX Gateway Fabric is left out: its Helm chart always gives the
# GatewayClass an NginxProxy that configures the Service, and before
# version 2.0 one Service made by the chart served every Gateway.
ISTIO_CONTROLLER = "istio.io/gateway-controller"
SERVICE_CONTROLLERS = {
    ISTIO_CONTROLLER: "Istio",
    "gateway.envoyproxy.io/gatewayclass-controller": "Envoy Gateway",
    "io.cilium/gateway-controller": "Cilium",
}
ISTIO_SERVICE_TYPE = "networking.istio.io/service-type"
# The label of the ConfigMap that holds the defaults of an Istio class.
ISTIO_CLASS_DEFAULTS = "gateway.istio.io/defaults-for-class"


def _mapping(value: Any) -> dict:
    """A part of a manifest that is a mapping. Null is an empty one."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise TypeError("expected a mapping")
    return value


def _items(value: Any) -> list:
    """A part of a manifest that is a list. Null is an empty one."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise TypeError("expected a list")
    return value


@dataclass
class GatewayResources:
    """What a scan holds that its routes are read against."""

    # Gateways and ListenerSets by (namespace, name).
    gateways: dict[tuple[str, Any], dict] = field(default_factory=dict)
    listener_sets: dict[tuple[str, Any], dict] = field(default_factory=dict)
    # ReferenceGrants by namespace.
    grants: dict[str, list[dict]] = field(default_factory=dict)
    # The spec of each GatewayClass manifest of a name, and of each AWS
    # LoadBalancerConfiguration manifest of a (namespace, name).
    classes: dict[Any, list[dict]] = field(default_factory=dict)
    configurations: dict[tuple[str, Any], list[dict]] = field(default_factory=dict)
    # The Istio classes whose defaults a ConfigMap of the scan sets.
    class_defaults: set[str] = field(default_factory=set)
    # The labels of the Namespace manifests by name.
    namespace_labels: dict[str, dict] = field(default_factory=dict)
    # The cloud provider of the cluster, if the scan is told.
    provider: str | None = None


@dataclass
class RouteGraph:
    """What one route adds to the graph."""

    hostnames: list[Any] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    gaps: list[CoverageGap] = field(default_factory=list)
    # Gateways that serve the route and whose exposure is not established,
    # as (namespace, name).
    gateways: list[tuple[str, Any]] = field(default_factory=list)


def _granted(
    grants: list[dict], route_kind: str, route_namespace: str, service: Any
) -> bool:
    """Whether a ReferenceGrant lets routes of a namespace use a Service."""
    for grant in grants:
        spec = _mapping(grant.get("spec"))
        source = any(
            item.get("group") == GATEWAY_GROUP
            and item.get("kind") == route_kind
            and item.get("namespace") == route_namespace
            for item in map(_mapping, _items(spec.get("from")))
        )
        target = any(
            not item.get("group")
            and item.get("kind") == "Service"
            and item.get("name") in (None, "", service)
            for item in map(_mapping, _items(spec.get("to")))
        )
        if source and target:
            return True
    return False


def _matches(kind: str, rule: dict) -> str:
    """The requests a rule takes, for the reason of a call."""
    if kind not in HTTP_KINDS:
        # A rule of another kind takes every connection of its listener.
        return ""
    texts = []
    # A rule without a match takes every request.
    for match in [_mapping(item) for item in _items(rule.get("matches"))] or [{}]:
        if kind == "GRPCRoute":
            method = _mapping(match.get("method"))
            texts.append(
                f"method {method.get('service') or '*'}/{method.get('method') or '*'}"
            )
        else:
            # A match without a path takes every path.
            path = _mapping(match.get("path"))
            texts.append(
                f"path {path.get('value') or '/'} ({path.get('type') or 'PathPrefix'})"
            )
    return ", ".join(dict.fromkeys(texts))


def _backends(rule: dict, filtered: bool) -> list[tuple[dict, bool]]:
    """The backends of a rule, and whether each only receives a mirror.

    filtered says whether rules of the kind have filters. Where they have
    none the API server drops the field, so nothing is mirrored.
    """
    backends = [(_mapping(ref), False) for ref in _items(rule.get("backendRefs"))]
    if not filtered:
        return backends
    mirrors = []
    for holder in (rule, *(ref for ref, _ in backends)):
        for item in map(_mapping, _items(holder.get("filters"))):
            mirror = _mapping(item.get("requestMirror")).get("backendRef")
            if mirror is not None:
                mirrors.append((_mapping(mirror), True))
    return [*backends, *mirrors]


def _agreed(declarations: list[dict] | None) -> dict | None:
    """The spec of a resource, if it is in the scan and its manifests agree."""
    if declarations and all(spec == declarations[0] for spec in declarations):
        return declarations[0]
    return None


def _class_exposure(
    states: dict[str, ExposureState],
    controller: str,
    product: str,
    class_name: str,
    resources: GatewayResources,
) -> Exposure | None:
    """The exposure that a class of a documented name establishes.

    A class of that name that another controller serves is not the documented
    one. A scan without the GatewayClass relies on the provider, which
    installs these classes itself.
    """
    state = states.get(class_name)
    declared = resources.classes.get(class_name, [])
    if state is None or any(
        spec.get("controllerName") != controller for spec in declared
    ):
        return None
    return Exposure(state, f"{product} class {class_name}")


def _configuration(
    ref: Any, namespace: Any, resources: GatewayResources
) -> dict | None:
    """The AWS LoadBalancerConfiguration that a parametersRef names.

    Empty without a reference. None when the reference cannot be resolved.
    """
    if ref is None:
        return {}
    ref = _mapping(ref)
    name = ref.get("name")
    if (
        ref.get("group") != AWS_GROUP
        or ref.get("kind") != AWS_CONFIGURATION
        or not isinstance(name, str)
        or not isinstance(namespace, str)
    ):
        return None
    return _agreed(resources.configurations.get((namespace, name)))


def _aws_exposure(
    gateway_spec: dict, namespace: str, class_name: str, resources: GatewayResources
) -> Exposure | None:
    """The exposure that the AWS Load Balancer Controller gives a Gateway."""
    of_class = _agreed(resources.classes.get(class_name))
    if of_class is None:
        return None
    controller = of_class.get("controllerName")
    if not isinstance(controller, str) or controller not in AWS_CONTROLLERS:
        return None
    class_ref = of_class.get("parametersRef")
    first = _configuration(class_ref, _mapping(class_ref).get("namespace"), resources)
    # The reference of a Gateway has no namespace: it is to its own.
    second = _configuration(
        _mapping(gateway_spec.get("infrastructure")).get("parametersRef"),
        namespace,
        resources,
    )
    if first is None or second is None:
        return None
    # The mode is read from the configuration of the class alone.
    mode = first.get("mergingMode")
    if mode == "prefer-gateway":
        first, second = second, first
    elif mode is not None and mode != "prefer-gateway-class":
        return None
    scheme = second.get("scheme") if first.get("scheme") is None else first["scheme"]
    if scheme is None:
        return Exposure(
            ExposureState.PRIVATE,
            "AWS Load Balancer Controller default scheme internal",
        )
    state = AWS_SCHEMES.get(scheme) if isinstance(scheme, str) else None
    if state is None:
        return None
    return Exposure(state, f"AWS Load Balancer Controller scheme {scheme}")


def _controller_exposure(
    gateway_spec: dict,
    own_annotations: dict,
    class_name: str,
    resources: GatewayResources,
) -> Exposure | None:
    """The exposure of the Service that a controller in the cluster creates
    for a Gateway. own_annotations are those of the Gateway itself."""
    declared = resources.classes.get(class_name) or [{}]
    controller = declared[0].get("controllerName")
    if (
        not isinstance(controller, str)
        or controller not in SERVICE_CONTROLLERS
        or any(spec.get("controllerName") != controller for spec in declared)
        # Parameters configure the Service, and the scan does not read them.
        or any(spec.get("parametersRef") is not None for spec in declared)
    ):
        return None
    infrastructure = _mapping(gateway_spec.get("infrastructure"))
    annotations = _mapping(infrastructure.get("annotations"))
    if infrastructure.get("parametersRef") is not None or _items(
        gateway_spec.get("addresses")
    ):
        return None
    product = SERVICE_CONTROLLERS[controller]
    if controller == ISTIO_CONTROLLER:
        if class_name in resources.class_defaults:
            return None
        if own_annotations.get(ISTIO_SERVICE_TYPE, "LoadBalancer") != "LoadBalancer":
            return None
    if resources.provider not in PROVIDERS:
        # Which annotation the cluster reads, and what it creates without
        # one, depends on the provider.
        return None
    if not annotations and (
        declared_schemes(own_annotations, (resources.provider,))
        or load_balancer_scheme({}, own_annotations, resources.provider)
        != "internet-facing"
    ):
        # Whether a controller copies the annotations of the Gateway itself
        # to the Service is a setting of its own, so one that would change
        # the load balancer says neither internal nor public.
        return None
    scheme = load_balancer_scheme({}, annotations, resources.provider)
    if scheme == "internal":
        return Exposure(
            ExposureState.PRIVATE, f"{product} Gateway Service with an internal scheme"
        )
    if scheme == "internet-facing":
        return Exposure(
            ExposureState.PUBLIC,
            f"{product} Gateway Service without an internal scheme",
        )
    return None


def gateway_exposure(
    gateway_spec: dict,
    own_annotations: dict,
    namespace: str,
    resources: GatewayResources,
) -> Exposure:
    """Where a Gateway is reached from, if that is established.

    own_annotations are those of the Gateway itself, and namespace is its
    namespace.
    """
    class_name = gateway_spec.get("gatewayClassName")
    exposure = None
    if not isinstance(class_name, str):
        return Exposure(ExposureState.UNKNOWN, EXPOSURE_UNKNOWN)
    if resources.provider == "gke":
        exposure = _class_exposure(
            GKE_CLASSES, GKE_CONTROLLER, "GKE Gateway", class_name, resources
        )
    elif resources.provider == "azure":
        exposure = _class_exposure(
            AZURE_CLASSES,
            AZURE_CONTROLLER,
            "Application Gateway for Containers",
            class_name,
            resources,
        )
        if (
            exposure is not None
            and exposure.state == ExposureState.PRIVATE
            and _items(gateway_spec.get("addresses"))
        ):
            # A frontend that was made outside the cluster is named as an
            # address. The class did not make it, so it does not describe it.
            exposure = None
    elif resources.provider == "aws":
        exposure = _aws_exposure(gateway_spec, namespace, class_name, resources)
    return (
        exposure
        # A class of a cloud provider is served by its controller, so a
        # class that a controller in the cluster serves is none of those.
        or _controller_exposure(gateway_spec, own_annotations, class_name, resources)
        or Exposure(ExposureState.UNKNOWN, EXPOSURE_UNKNOWN)
    )


def _allows_kind(listener: dict, route_kind: str) -> bool:
    """Whether a listener takes routes of a kind."""
    kinds = _items(_mapping(listener.get("allowedRoutes")).get("kinds"))
    if kinds:
        return any(
            (GATEWAY_GROUP if item.get("group") is None else item.get("group"))
            == GATEWAY_GROUP
            and item.get("kind") == route_kind
            for item in map(_mapping, kinds)
        )
    # Without a list, the protocol decides.
    return route_kind in PROTOCOL_KINDS.get(listener.get("protocol"), ROUTE_KINDS)


def _allows_namespace(
    namespaces: Any,
    default: str,
    own_namespace: str,
    namespace: str,
    namespace_labels: dict[str, dict],
) -> bool | None:
    """Whether a namespace rule takes a route or ListenerSet of a namespace.

    None is undecided. default is what the API takes for a rule without a
    from, and own_namespace is the namespace that Same means.
    """
    namespaces = _mapping(namespaces)
    source = default if namespaces.get("from") is None else namespaces["from"]
    if source == "Same":
        return namespace == own_namespace
    if source == "All":
        return True
    if source == "None":
        return False
    if source != "Selector":
        raise ValueError("unknown Gateway namespace setting")
    if namespaces.get("selector") is None:
        # A selector that is not there selects nothing.
        return False
    labels = {
        **namespace_labels.get(namespace, {}),
        # Every namespace carries its name as this label.
        NAMESPACE_NAME_LABEL: namespace,
    }
    return selector_matches(
        labels, _mapping(namespaces["selector"]), namespace in namespace_labels
    )


def _covers(wildcard: str, host: str) -> bool:
    """Whether a wildcard hostname takes a host: one or more labels more."""
    return host.endswith(wildcard[1:])


def _shared(listener_host: str, route_host: str) -> str | None:
    """The hostname that a listener and a route both serve, the narrower one."""
    if listener_host == route_host:
        return route_host
    if listener_host.startswith("*."):
        # A narrower wildcard of the route is covered like a name.
        if _covers(listener_host, route_host):
            return route_host
        if route_host.startswith("*.") and _covers(route_host, listener_host[2:]):
            return listener_host
    elif route_host.startswith("*.") and _covers(route_host, listener_host):
        return listener_host
    return None


def _served_hostnames(listener: dict, route_hostnames: list) -> list:
    """The hostnames of a route that a listener serves."""
    host = listener.get("hostname")
    if not host:
        # A listener without a hostname serves every one.
        return route_hostnames or ["*"]
    if not route_hostnames:
        return [host]
    shared = (_shared(str(host), str(name)) for name in route_hostnames)
    return [name for name in shared if name is not None]


def _attachment(
    route_kind: str,
    route_namespace: str,
    route_hostnames: list,
    own_namespace: str,
    spec: dict,
    section: Any,
    port: Any,
    namespace_labels: dict[str, dict],
) -> tuple[list, bool]:
    """The hostnames a parent serves a route under, and whether any listener
    was undecided.

    spec is that of the Gateway or ListenerSet, in own_namespace. A route is
    attached when at least one of the listeners it names allows it. A
    hostname of the route that no such listener shares is ignored, and a
    route left without one is not attached.
    """
    hostnames: list = []
    undecided = False
    for listener in map(_mapping, _items(spec.get("listeners"))):
        if section is not None and listener.get("name") != section:
            continue
        if port is not None and listener.get("port") != port:
            continue
        if not _allows_kind(listener, route_kind):
            continue
        allowed = _allows_namespace(
            _mapping(listener.get("allowedRoutes")).get("namespaces"),
            "Same",
            own_namespace,
            route_namespace,
            namespace_labels,
        )
        if allowed is False:
            continue
        served = _served_hostnames(listener, route_hostnames)
        if served and allowed is None:
            undecided = True
        hostnames.extend(served)
    return hostnames, undecided


def _parent_kind(ref: dict) -> str | None:
    """The kind that a parent reference names, if it is one the scan reads."""
    group = GATEWAY_GROUP if ref.get("group") is None else ref.get("group")
    kind = ref.get("kind") or "Gateway"
    if group == GATEWAY_GROUP and kind in ("Gateway", "ListenerSet"):
        return kind
    return None


def _set_gateway(
    spec: dict, namespace: str, gateways: dict[tuple[str, Any], dict]
) -> tuple[tuple[str, Any] | None, dict | None]:
    """The Gateway that a ListenerSet adds listeners to, and its manifest if
    the scan holds it. No Gateway when the parent is of another kind."""
    ref = _mapping(spec.get("parentRef"))
    if _parent_kind(ref) != "Gateway":
        return None, None
    key = (ref.get("namespace") or namespace, ref.get("name"))
    return key, gateways.get(key)


def _read(resource: dict, what: str, read: Callable[[dict], Any]) -> Any:
    """What a part of a Gateway or ListenerSet says.

    A shape that cannot be read is in that manifest, not in that of the
    route, so the error names it.
    """
    try:
        return read(_mapping(resource["doc"].get("spec")))
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"{resource['file']}: invalid {what}") from exc


def route_graph(
    route: dict,
    resources: GatewayResources,
    has_service: Callable[[Any, str], Any],
) -> RouteGraph:
    """What a route adds to the graph."""
    kind = route["kind"]
    namespace = route["namespace"]
    spec = _mapping(route["doc"].get("spec"))
    evidence = Evidence(file=route["file"], resource_name=route["name"])
    labels = resources.namespace_labels
    result = RouteGraph()

    def gap(code: str, message: str) -> None:
        result.gaps.append(CoverageGap(code, route["file"], route["name"], message))

    parents = []
    for ref in map(_mapping, _items(spec.get("parentRefs"))):
        parent_kind = _parent_kind(ref)
        if parent_kind is None:
            # A Service parent is a mesh route, which is not a way in.
            gap("k8s.route_parent_unmodeled", "Route parent is not a Gateway")
            continue
        parents.append(
            (
                parent_kind,
                ref.get("namespace") or namespace,
                ref.get("name"),
                ref.get("sectionName"),
                ref.get("port"),
            )
        )
    scope = spec.get("useDefaultGateways")
    defaults_absent = False
    if scope == "All":
        # A default Gateway claims the route under the usual listener rules,
        # whichever listener the route names.
        claiming = sorted(
            key
            for key, gateway in resources.gateways.items()
            if _read(gateway, "Gateway", lambda s: s.get("defaultScope")) == "All"
        )
        parents.extend(("Gateway", *key, None, None) for key in claiming)
        defaults_absent = not claiming
    elif scope not in (None, "", "None"):
        gap("k8s.route_parent_unmodeled", DEFAULT_SCOPE_UNKNOWN)
    if not parents and not defaults_absent:
        # No Gateway serves the route, so it is a way to nothing.
        return result

    calls = []
    # What the scan cannot confirm of the backends. It counts only if a
    # Gateway serves the route, since nothing reaches them otherwise.
    backend_gaps = len(result.gaps)
    for rule in map(_mapping, _items(spec.get("rules"))):
        match = _matches(kind, rule)
        for ref, mirrored in _backends(rule, kind in HTTP_KINDS):
            name = ref.get("name")
            if (
                ref.get("group")
                or (ref.get("kind") or "Service") != "Service"
                or not name
            ):
                gap(
                    "k8s.route_backend_unmodeled",
                    "Route backend does not reference a Service",
                )
                continue
            target_namespace = ref.get("namespace") or namespace
            if target_namespace != namespace and not _granted(
                resources.grants.get(target_namespace, []), kind, namespace, name
            ):
                gap(
                    "k8s.route_reference_not_granted",
                    "Route backend in another namespace has no ReferenceGrant "
                    "in the scan input",
                )
            if not has_service(name, target_namespace):
                gap(
                    "k8s.route_service_unresolved",
                    "Route backend Service is absent from the scan input",
                )
            words = [
                kind,
                "ingress",
                match,
                "mirrored" if mirrored else "",
                f"to port {ref.get('port')}",
            ]
            calls.append(
                (f"workload:{target_namespace}:{name}", " ".join(filter(None, words)))
            )

    unconfirmed = result.gaps[backend_gaps:]
    del result.gaps[backend_gaps:]
    # The API server drops the hostnames of a kind that has none.
    route_hostnames = [] if kind in HOSTLESS_KINDS else _items(spec.get("hostnames"))
    undecided: list[str] = []

    def serve(hostnames: list, exposure: Exposure, where: str) -> None:
        for host in hostnames:
            if host not in result.hostnames:
                result.hostnames.append(host)
            for target, text in calls:
                result.edges.append(
                    Edge(
                        from_node=f"endpoint:{host}",
                        to_node=target,
                        type=EdgeType.CALLS,
                        evidence=[evidence],
                        reason=f"{text}; {where}",
                        exposure=exposure,
                        network_rule=NetworkRule.INGRESS,
                    )
                )

    for parent_kind, parent_namespace, parent_name, section, port in parents:
        where = f"{parent_kind} {parent_namespace}/{parent_name}"
        # The manifest that holds the listeners, and the Gateway behind it.
        gateway_key = (parent_namespace, parent_name)
        if parent_kind == "Gateway":
            holder = gateway = resources.gateways.get(gateway_key)
            absent = GATEWAY_ABSENT if holder is None else None
        else:
            holder = resources.listener_sets.get(gateway_key)
            gateway, absent = None, LISTENER_SET_ABSENT
        unsure = []
        if parent_kind == "ListenerSet" and holder is not None:
            gateway_key, gateway = _read(
                holder,
                "ListenerSet parent",
                lambda s: _set_gateway(s, parent_namespace, resources.gateways),
            )
            if gateway_key is None:
                gap("k8s.route_parent_unmodeled", "ListenerSet parent is not a Gateway")
                continue
            where = f"{where} of Gateway {gateway_key[0]}/{gateway_key[1]}"
            absent = LISTENER_SET_GATEWAY_ABSENT if gateway is None else None
            if gateway is not None:
                # A Gateway takes no ListenerSet unless it says so.
                taken = _read(
                    gateway,
                    "Gateway allowedListeners",
                    lambda s: _allows_namespace(
                        _mapping(s.get("allowedListeners")).get("namespaces"),
                        "None",
                        gateway_key[0],
                        parent_namespace,
                        labels,
                    ),
                )
                if taken is False:
                    continue
                if taken is None:
                    unsure.append(LISTENER_SET_UNRESOLVED)
        # A parent that is not in the scan cannot reject the route.
        hostnames = route_hostnames or ["*"]
        if holder is not None:
            hostnames, open_selector = _read(
                holder,
                f"{parent_kind} listener",
                lambda s: _attachment(
                    kind,
                    namespace,
                    route_hostnames,
                    parent_namespace,
                    s,
                    section,
                    port,
                    labels,
                ),
            )
            if not hostnames:
                # No listener serves the route, so this parent is no way in
                # for it.
                continue
            if open_selector:
                unsure.append(ATTACHMENT_UNRESOLVED)
        undecided.extend(unsure)
        if gateway is None:
            gap("k8s.route_gateway_unresolved", absent)
            exposure = Exposure(ExposureState.UNKNOWN, absent)
            where = f"{where} absent from the scan"
        else:
            class_name, exposure = _read(
                gateway,
                "Gateway",
                lambda s: (
                    s.get("gatewayClassName"),
                    gateway_exposure(
                        s,
                        _mapping(
                            _mapping(gateway["doc"].get("metadata")).get("annotations")
                        ),
                        gateway_key[0],
                        resources,
                    ),
                ),
            )
            if exposure.state == ExposureState.UNKNOWN:
                result.gateways.append(gateway_key)
            where = f"{where} class {class_name or 'unspecified'}"
        serve(hostnames, exposure, where)
    if defaults_absent:
        # The route asks to be published, and default Gateways are often
        # kept in another repository. One that is not in the scan cannot
        # reject the route.
        gap("k8s.route_gateway_unresolved", DEFAULT_GATEWAYS_ABSENT)
        serve(
            route_hostnames or ["*"],
            Exposure(ExposureState.UNKNOWN, DEFAULT_GATEWAYS_ABSENT),
            "default Gateways absent from the scan",
        )
    if result.hostnames:
        result.gaps.extend(unconfirmed)
    for message in undecided:
        gap("k8s.route_attachment_unresolved", message)
    for host in result.hostnames:
        if str(host) in ("public", "private") or ":" in str(host):
            # Not a DNS name. The endpoint would merge with a node that stands
            # for the internet, the network around the cluster, a CIDR, or
            # another resource.
            gap(
                "k8s.node_id_collision",
                "Route hostname is merged with a reserved endpoint ID",
            )
    return result
