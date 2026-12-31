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
namespaces without a ReferenceGrant, is still a call, with a gap. The last
is a restriction of the call too, so that the grant shows as a change of it.
"""

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

import yaml

from boundarydiff.model.boundary import (
    Edge,
    EdgeType,
    Evidence,
    Exposure,
    ExposureState,
    NetworkRule,
    Node,
    NodeType,
)
from boundarydiff.model.coverage import CoverageGap
from boundarydiff.parsers import limits
from boundarydiff.parsers.alb_ingress import limited
from boundarydiff.parsers.manifest_yaml import ManifestLoader
from boundarydiff.parsers.network_policy import NAMESPACE_NAME_LABEL
from boundarydiff.parsers.network_policy import _matches as selector_matches
from boundarydiff.parsers.route_restrictions import (
    NO_GRANT,
    NO_TRAFFIC,
    admitted_from,
    filter_restrictions,
    listener_restrictions,
    listeners,
    rule_conditions,
)
from boundarydiff.parsers.route_restrictions import items as _items
from boundarydiff.parsers.route_restrictions import mapping as _mapping
from boundarydiff.parsers.service_exposure import PROVIDERS
from boundarydiff.parsers.service_exposure import _declared as declared_schemes
from boundarydiff.parsers.service_exposure import (
    _load_balancer_scheme as load_balancer_scheme,
)
from boundarydiff.parsers.source_ranges import ANNOTATION as RANGES_ANNOTATION
from boundarydiff.parsers.source_ranges import UNREAD, annotated, ranges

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
AWS_NETWORK_CONTROLLER = "gateway.k8s.aws/nlb"
AWS_CONTROLLERS = frozenset({"gateway.k8s.aws/alb", AWS_NETWORK_CONTROLLER})
SOURCE_RANGES = "loadBalancerSourceRanges"
AWS_SCHEMES = {
    "internal": ExposureState.PRIVATE,
    "internet-facing": ExposureState.PUBLIC,
}
# Controllers that run in the cluster and create a Service for each Gateway,
# of type LoadBalancer unless something says otherwise, with the annotations
# of spec.infrastructure.annotations on it. The cloud provider then creates
# the load balancer that those annotations ask for, as it does for a Service
# in the scan. Read from the source of each controller:
#   Istio, pilot/pkg/config/kube/gatewaycommon/deploymentcontroller.go: the
#     networking.istio.io/service-type annotation of the Gateway sets the
#     type. The service key of a ConfigMap is a strategic merge patch of the
#     Service: first that of the ConfigMap in the root namespace with the
#     defaults-for-class label, then that of the ConfigMap that
#     spec.infrastructure.parametersRef names in the namespace of the
#     Gateway. A ConfigMap that is named and absent stops the deployment.
#   Envoy Gateway, internal/gatewayapi/contexts.go and
#     internal/infrastructure/kubernetes/proxy/resource_provider.go: the
#     envoyService of an EnvoyProxy sets the type, the load balancer class,
#     annotations that are copied over those of the Gateway, and a patch
#     that internal/utils/merge.go applies to the finished Service, as a
#     strategic merge patch unless its type says JSONMerge. The EnvoyProxy
#     is named by the parametersRef of the GatewayClass or of the Gateway,
#     and that of the Gateway replaces that of the class. From version 1.8,
#     internal/gatewayapi/envoyproxy_merge.go merges the two instead when
#     that of the Gateway sets a mergeType other than Replace: that of the
#     Gateway, as the API server stores it, is a strategic merge patch or a
#     JSON merge patch of that of the class. mergeGateways on the EnvoyProxy
#     of the class gives every Gateway of the class one Service, built from
#     that EnvoyProxy alone. InitIRs of internal/gatewayapi/translator.go
#     gives it the annotations of whichever Gateway of the class is
#     handled last, one that was not accepted included, and
#     internal/gatewayapi/address.go the addresses of the last accepted
#     one, which become external IPs unless the Service is a ClusterIP. So
#     any Gateway of the class can be the one that decides, and only a
#     scan that is told it holds them all can evaluate each.
#   Cilium, operator/pkg/model/ingestion/gateway_config.go and
#     translation/gateway-api/translator.go: the service of the
#     CiliumGatewayClassConfig that the GatewayClass names sets the type,
#     LoadBalancer or NodePort, and the load balancer class.
#   NGINX Gateway Fabric, internal/controller/provisioner/objects.go and
#     state/graph/nginxproxy.go: kubernetes.service of an NginxProxy sets
#     the type, the load balancer class, and patches, which applyPatches
#     applies to the JSON of the finished Service in order: a strategic
#     merge patch unless the type says Merge or JSONPatch, and one without a
#     value is passed over. A JSON patch is run by evanphx/json-patch, where
#     an operation fails that adds below a member that is not there, or
#     replaces or removes one. A patch that fails leaves the Service without
#     any patch. The JSON of the Service holds an annotations object only
#     where there is an annotation, and the annotations are those of
#     spec.infrastructure.annotations, of which later releases leave out the
#     keys that the controller writes itself. The NginxProxy of the Gateway
#     is merged field by field over that of the GatewayClass, and a service
#     that leaves its type out is a LoadBalancer, which the API server
#     writes into the resource. A list of patches on both is decoded entry
#     over entry: the list ends where that of the Gateway ends, and a member
#     that an entry of the Gateway leaves out stays as the class has it. The
#     API server writes the default type into every entry, so only a value
#     can be left out. Before version 2.0 one Service made by the chart
#     served every Gateway. Version 2.0 moved NginxProxy to v1alpha2, so
#     that version in the scan is what says a Gateway has a Service of its
#     own.
# For each, an address on the Gateway becomes an external IP, a fixed IP, or
# a Service made by hand. Each also has settings of its installation that no
# manifest shows, such as the host network mode of Cilium. The scan takes
# the controller to run with the defaults of its installation.
ISTIO_CONTROLLER = "istio.io/gateway-controller"
ENVOY_CONTROLLER = "gateway.envoyproxy.io/gatewayclass-controller"
CILIUM_CONTROLLER = "io.cilium/gateway-controller"
NGINX_CONTROLLER = "gateway.nginx.org/nginx-gateway-controller"
SERVICE_CONTROLLERS = {
    ISTIO_CONTROLLER: "Istio",
    ENVOY_CONTROLLER: "Envoy Gateway",
    CILIUM_CONTROLLER: "Cilium",
    NGINX_CONTROLLER: "NGINX Gateway Fabric",
}
ENVOY_PROXY = "EnvoyProxy"
CILIUM_CONFIG = "CiliumGatewayClassConfig"
NGINX_PROXY = "NginxProxy"
# The kinds that configure the Service of a Gateway, with their API groups.
SERVICE_SETTINGS = {
    ENVOY_PROXY: "gateway.envoyproxy.io",
    CILIUM_CONFIG: "cilium.io",
    NGINX_PROXY: "gateway.nginx.org",
}
NGINX_VERSION = "gateway.nginx.org/v1alpha2"
CONFIG_MAP = "ConfigMap"
ISTIO_SERVICE_TYPE = "networking.istio.io/service-type"
# The label of the ConfigMap that holds the defaults of an Istio class, and
# the namespace Istio reads it in unless its installation renames it.
ISTIO_CLASS_DEFAULTS = "gateway.istio.io/defaults-for-class"
ISTIO_ROOT_NAMESPACE = "istio-system"
# The parts of a Service patch that are read. Any other part establishes
# nothing: it can decide where the Service is reached from, as externalIPs
# does, or make a Service that the API server refuses. Istio builds a Service
# that takes another type. Envoy Gateway and NGINX Gateway Fabric set fields
# on theirs that the API server allows for one type alone, such as
# externalTrafficPolicy, so for them a patch of the type is read only where
# it names the type the Service has, which changes nothing.
PATCH_METADATA = frozenset({"annotations", "labels"})
PATCH_SPEC = frozenset({"loadBalancerClass"})
ISTIO_PATCH_SPEC = PATCH_SPEC | {"ports", "type"}
# The types of patch that each controller defines.
ENVOY_PATCHES = (None, "StrategicMerge", "JSONMerge")
NGINX_PATCHES = (None, "StrategicMerge", "Merge", "JSONPatch")
ENVOY_MERGES = ("StrategicMerge", "JSONMerge")
# The members of a Service that an operation of a JSON patch is run on.
ANNOTATIONS_PATH = "/metadata/annotations"
CLASS_PATH = "/spec/loadBalancerClass"
TYPE_PATH = "/spec/type"
# The domains of the annotations that NGINX Gateway Fabric writes on what it
# creates. Its later releases do not copy one of its own keys from the
# Gateway, so a Service is not known to hold an annotation of these.
NGINX_OWN_KEYS = (
    "app.kubernetes.io/",
    "gateway.networking.k8s.io/",
    "gateway.nginx.org/",
)


# The name of a GatewayClass, as the API server takes it: a DNS subdomain.
CLASS_NAME = re.compile(
    r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*"
)
MAX_CLASS_NAME = 253
# What a Gateway gives a Service that it shares with the others of its class:
# whether it has addresses, the annotations of its spec.infrastructure, and
# its own annotations.
ClassMember = tuple[bool, dict, dict]


def named_gateway_classes(values: Iterable[Any]) -> frozenset[str]:
    """Check the names of the classes whose Gateways a scan is told it holds
    all of.

    The names come from the command line. One that no GatewayClass can have
    is rejected, because it would match nothing and the scan would look as
    if it had been told of a class.
    """
    names = set()
    for value in values:
        if (
            not isinstance(value, str)
            or len(value) > MAX_CLASS_NAME
            or not CLASS_NAME.fullmatch(value)
        ):
            raise ValueError(
                f"Invalid Gateway class name {value!r}: expected the name of a "
                "GatewayClass"
            )
        names.add(value)
    return frozenset(names)


def class_member(doc: dict, classes: frozenset[str]) -> tuple[str, ClassMember] | None:
    """The class of a Gateway and what it gives a Service that it shares with
    the others of the class, if the class is one of these.

    A Gateway whose class is no name is of no class: the API server takes
    no such Gateway.
    """
    spec = _mapping(doc.get("spec"))
    class_name = spec.get("gatewayClassName")
    if not isinstance(class_name, str) or class_name not in classes:
        return None
    infrastructure = _mapping(spec.get("infrastructure"))
    return class_name, (
        bool(_items(spec.get("addresses"))),
        _mapping(infrastructure.get("annotations")),
        _mapping(_mapping(doc.get("metadata")).get("annotations")),
    )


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
    # What each resource that configures the Service of a Gateway says, by
    # kind, namespace, and name. Each manifest of a resource adds one.
    settings: dict[tuple[str, str, str], list[dict]] = field(default_factory=dict)
    # The ConfigMaps, by namespace and name, that hold the defaults of an
    # Istio class.
    class_defaults: dict[str, set[tuple[str, str]]] = field(default_factory=dict)
    # The labels of the Namespace manifests by name.
    namespace_labels: dict[str, dict] = field(default_factory=dict)
    # The cloud provider of the cluster, if the scan is told.
    provider: str | None = None
    # For each class whose Gateways the scan is told it holds all of, what
    # each Gateway manifest of the class gives a Service that the Gateways
    # of the class share. A Gateway that two manifests declare is in it
    # twice, since either can be the one that is applied.
    class_members: dict[str, list[ClassMember]] = field(default_factory=dict)


# Where a Gateway is reached from, and what its load balancer asks of a
# request besides.
Reached = tuple[Exposure, tuple[str, ...]]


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


def _matches(kind: str, rule: dict) -> tuple[str, list[str]]:
    """The requests a rule takes, for the reason of a call, and what it asks
    of them besides."""
    if kind not in HTTP_KINDS:
        # A rule of another kind takes every connection of its listener.
        return "", []
    texts = []
    # A rule without a match takes every request.
    matches = [_mapping(item) for item in _items(rule.get("matches"))] or [{}]
    for match in matches:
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
    return (
        ", ".join(dict.fromkeys(texts)),
        rule_conditions(kind, list(zip(texts, matches))),
    )


def _backends(
    rule: dict, filtered: bool, namespace: str
) -> list[tuple[dict, bool, list[str]]]:
    """The backends of a rule, whether each only receives a mirror, and what
    its own filters and its weight ask of a request.

    filtered says whether rules of the kind have filters. Where they have
    none the API server drops the field, so nothing is mirrored.
    """
    backends = []
    for ref in map(_mapping, _items(rule.get("backendRefs"))):
        own = filter_restrictions(ref, namespace) if filtered else []
        weight = ref.get("weight")
        if weight == 0 and weight is not False:
            own.append(NO_TRAFFIC)
        backends.append((ref, False, own))
    if not filtered:
        return backends
    mirrors = []
    for holder in (rule, *(ref for ref, _, _ in backends)):
        for item in map(_mapping, _items(holder.get("filters"))):
            mirror = _mapping(item.get("requestMirror")).get("backendRef")
            if mirror is not None:
                mirrors.append((_mapping(mirror), True, []))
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
) -> Reached | None:
    """Where a Gateway of the AWS Load Balancer Controller is reached from."""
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

    def value(name: str) -> Any:
        return second.get(name) if first.get(name) is None else first[name]

    scheme = value("scheme")
    if scheme is None:
        exposure = Exposure(
            ExposureState.PRIVATE,
            "AWS Load Balancer Controller default scheme internal",
        )
    else:
        state = AWS_SCHEMES.get(scheme) if isinstance(scheme, str) else None
        if state is None:
            return None
        exposure = Exposure(state, f"AWS Load Balancer Controller scheme {scheme}")
    if controller == AWS_NETWORK_CONTROLLER and value("disableSecurityGroup") is True:
        # Without a security group nothing holds the ranges.
        return exposure, ()
    groups = sorted(map(str, _items(value("securityGroups"))))
    if groups:
        # The controller then makes no group of its own from the ranges.
        return exposure, (f"security groups {', '.join(groups)}",)
    allowed = value("sourceRanges")
    # A list without a range takes no address.
    limit = None if allowed is None else ranges(allowed)
    prefixes = sorted(map(str, _items(value("securityGroupPrefixes"))))
    return limited(exposure, limit, prefixes), ()


def service_settings(kind: str, doc: dict) -> dict:
    """What a resource says about the Service of a Gateway.

    Read where the manifest is known, so that a wrong shape names it.
    """
    spec = _mapping(doc.get("spec"))
    if kind == ENVOY_PROXY:
        provider = spec.get("provider")
        settings: dict = {
            "merged": spec.get("mergeGateways"),
            "merge": spec.get("mergeType"),
            "service": None,
        }
        if provider is not None:
            provider = _mapping(provider)
            envoy_service = _mapping(provider.get("kubernetes")).get("envoyService")
            service = _mapping(envoy_service)
            patch = service.get("patch")
            settings["service"] = {
                "provider": provider.get("type"),
                "set": envoy_service is not None,
                "type": service.get("type"),
                "annotations": _mapping(service.get("annotations")),
                "class": service.get("loadBalancerClass"),
                "ranges": service.get(SOURCE_RANGES),
                "patch": None if patch is None else _mapping(patch),
            }
        return settings
    if kind == CILIUM_CONFIG:
        service = _mapping(spec.get("service"))
        return {
            "type": service.get("type"),
            "class": service.get("loadBalancerClass"),
            "ranges": service.get(SOURCE_RANGES),
            "refused": service.get("loadBalancerSourceRangesPolicy") == "Deny",
        }
    service = _mapping(spec.get("kubernetes")).get("service")
    return {
        "version": doc.get("apiVersion"),
        "set": service is not None,
        "type": _mapping(service).get("type"),
        "class": _mapping(service).get("loadBalancerClass"),
        "ranges": _mapping(service).get(SOURCE_RANGES),
        "patches": [
            _mapping(entry) for entry in _items(_mapping(service).get("patches"))
        ],
    }


def config_map_settings(doc: dict) -> dict:
    """The Service patch of a ConfigMap, where it has one.

    The shape of a ConfigMap is not judged. A patch that cannot be read is
    kept as None and establishes nothing where the ConfigMap is used.
    """
    data = doc.get("data")
    if data is None or data == {}:
        return {}
    if not isinstance(data, dict):
        return {"patch": None}
    return {"patch": data["service"]} if "service" in data else {}


def gateway_config_map(gateway: dict, namespace: str) -> tuple[str, str, str] | None:
    """The ConfigMap that a Gateway names as its parameters, as it is held."""
    spec = gateway.get("spec")
    infrastructure = spec.get("infrastructure") if isinstance(spec, dict) else None
    if not isinstance(infrastructure, dict):
        return None
    return _config_map(infrastructure.get("parametersRef"), namespace)


def _config_map(ref: Any, namespace: str) -> tuple[str, str, str] | None:
    if (
        not isinstance(ref, dict)
        or ref.get("group") != ""
        or ref.get("kind") != CONFIG_MAP
        or not isinstance(ref.get("name"), str)
    ):
        return None
    return (CONFIG_MAP, namespace, ref["name"])


def _settings(
    ref: Any, kind: str, namespace: Any, resources: GatewayResources
) -> dict | None:
    """The resource of a kind that a parametersRef names.

    None when the reference is to something else, or when the resource is
    not in the scan or its manifests differ.
    """
    ref = _mapping(ref)
    name = ref.get("name")
    if (
        ref.get("group") != SERVICE_SETTINGS[kind]
        or ref.get("kind") != kind
        or not isinstance(name, str)
        or not isinstance(namespace, str)
    ):
        return None
    return _agreed(resources.settings.get((kind, namespace, name)))


# The Service of a Gateway as far as it decides exposure: its type, its
# annotations, its load balancer class, and its source ranges. A type that
# is left out is LoadBalancer for every controller.
Service = tuple[Any, dict, Any, Any]
# A Service that a Gateway may have, if the scan can say what it is, with the
# annotations it was built from: those of the spec.infrastructure of a
# Gateway, and those of that Gateway itself.
Built = tuple[Service | None, dict, dict]


def _or_default(service_type: Any) -> Any:
    return "LoadBalancer" if service_type is None else service_type


def _has_null(value: Any) -> bool:
    """Whether a member of a mapping is null, at any depth. A list is not
    looked into: no part of a patch that is read holds one."""
    if isinstance(value, dict):
        return any(_has_null(item) for item in value.values())
    return value is None


def _envoy_merged(of_class: dict, of_gateway: dict | None) -> dict | None:
    """What two EnvoyProxy resources say about the Service once that of the
    Gateway is merged into that of the class. None where the result is not
    evaluated.

    A strategic merge patch and a JSON merge patch do the same to the parts
    that are read: a member of the Gateway replaces that of the class, and
    the annotations are merged key by key.
    """
    if of_gateway is None:
        # No provider on that of the Gateway leaves that of the class.
        return of_class
    if not of_gateway["set"]:
        # A provider without an envoyService leaves that of the class.
        return {**of_class, "provider": of_gateway["provider"]}
    patch = of_gateway["patch"]
    if patch is not None and (of_class["patch"] is not None or _has_null(patch)):
        # Two patches are merged member by member, which is not read. A
        # patch that is new to the class is taken without its nulls, so it
        # no longer removes what it was written to remove.
        return None
    return {
        "provider": of_gateway["provider"],
        "set": True,
        # The API server writes the default type into an envoyService.
        "type": _or_default(of_gateway["type"]),
        "annotations": {**of_class["annotations"], **of_gateway["annotations"]},
        "class": (
            of_class["class"] if of_gateway["class"] is None else of_gateway["class"]
        ),
        "ranges": (
            of_class["ranges"] if of_gateway["ranges"] is None else of_gateway["ranges"]
        ),
        "patch": of_class["patch"] if patch is None else patch,
    }


def _envoy_built(service: dict | None, annotations: dict) -> Service | None:
    """The Service that the provider of an EnvoyProxy gives a Gateway with
    these annotations."""
    if service is None:
        return ("LoadBalancer", annotations, None, None)
    if service["provider"] != "Kubernetes":
        return None
    built = (
        _or_default(service["type"]),
        {**annotations, **service["annotations"]},
        service["class"],
        service["ranges"],
    )
    patch = service["patch"]
    if patch is None:
        return built
    if patch.get("type") not in ENVOY_PATCHES:
        return None
    return _patched(built, patch.get("value"), PATCH_SPEC)


def _envoy_services(
    class_ref: Any,
    gateway_ref: Any,
    namespace: str,
    class_name: str,
    annotations: dict,
    own_annotations: dict,
    resources: GatewayResources,
) -> list[Built]:
    """Each Service that a Gateway of Envoy Gateway may have: one for each
    release that builds it differently and, where the Gateways of the class
    share one, one for each Gateway that it may take its annotations from."""

    def of_this(*services: Service | None) -> list[Built]:
        return [(service, annotations, own_annotations) for service in services]

    of_class = of_gateway = None
    if class_ref is not None:
        of_class = _settings(
            class_ref, ENVOY_PROXY, _mapping(class_ref).get("namespace"), resources
        )
        if of_class is None:
            return of_this(None)
    merged = None if of_class is None else of_class["merged"]
    if merged is True:
        # The parameters of a merged Gateway are not read.
        built = _envoy_built(of_class["service"], annotations)
        if built is None or built[0] == "ClusterIP":
            # The type of the one Service is that of the class alone, and
            # the address of a ClusterIP Service stays inside the cluster.
            return of_this(built)
        # The one Service takes its annotations, and its addresses as
        # external IPs, from whichever Gateway of the class is handled
        # last. Only a scan that is told it holds them all knows them.
        members = resources.class_members.get(class_name, [])
        if not members or any(addressed for addressed, _, _ in members):
            return of_this(None)
        return [
            (_envoy_built(of_class["service"], of_spec), of_spec, of_itself)
            for _, of_spec, of_itself in members
        ]
    if merged is not None and merged is not False:
        return of_this(None)
    if gateway_ref is None:
        return of_this(_envoy_built(of_class and of_class["service"], annotations))
    # The reference of a Gateway has no namespace: it is to its own.
    of_gateway = _settings(gateway_ref, ENVOY_PROXY, namespace, resources)
    if of_gateway is None or not (
        of_gateway["merged"] is None or of_gateway["merged"] is False
    ):
        return of_this(None)
    alone = _envoy_built(of_gateway["service"], annotations)
    if (
        of_gateway["merge"] in (None, "Replace")
        or of_class is None
        or of_class["service"] is None
    ):
        return of_this(alone)
    if of_gateway["merge"] not in ENVOY_MERGES:
        return of_this(None)
    # A release that knows the mergeType merges the two, and an earlier one
    # takes that of the Gateway alone.
    both = _envoy_merged(of_class["service"], of_gateway["service"])
    return of_this(alone, None if both is None else _envoy_built(both, annotations))


def _cilium_service(
    class_ref: Any, gateway_ref: Any, annotations: dict, resources: GatewayResources
) -> Service | None:
    if gateway_ref is not None:
        # Cilium reads its configuration from the class alone.
        return None
    if class_ref is None:
        return ("LoadBalancer", annotations, None, None)
    config = _settings(
        class_ref, CILIUM_CONFIG, _mapping(class_ref).get("namespace"), resources
    )
    if config is None or _or_default(config["type"]) != "LoadBalancer":
        # The kind defines LoadBalancer and NodePort alone.
        return None
    # A list of ranges that are refused leaves every other address.
    ranges = None if config["refused"] else config["ranges"]
    return ("LoadBalancer", annotations, config["class"], ranges)


def _nginx_service(
    class_ref: Any,
    gateway_ref: Any,
    namespace: str,
    annotations: dict,
    resources: GatewayResources,
) -> Service | None:
    proxies = [
        _settings(
            class_ref, NGINX_PROXY, _mapping(class_ref).get("namespace"), resources
        )
    ]
    if gateway_ref is not None:
        proxies.append(_settings(gateway_ref, NGINX_PROXY, namespace, resources))
    if any(proxy is None or proxy["version"] != NGINX_VERSION for proxy in proxies):
        return None
    of_class, of_gateway = proxies[0], proxies[-1]
    patches = _nginx_patches(of_class["patches"], of_gateway["patches"])
    if patches is None:
        return None
    # The annotations that every release copies to the Service.
    copied = {
        key: value
        for key, value in annotations.items()
        if not key.startswith(NGINX_OWN_KEYS)
    }
    service: Service = (
        _or_default((of_gateway if of_gateway["set"] else of_class)["type"]),
        copied,
        of_class["class"] if of_gateway["class"] is None else of_gateway["class"],
        of_class["ranges"] if of_gateway["ranges"] is None else of_gateway["ranges"],
    )
    # Whether the JSON of the Service is known to hold an annotations
    # object, which an operation of a JSON patch can depend on.
    held = bool(copied)
    for patch in patches:
        if patch.get("type") not in NGINX_PATCHES:
            return None
        value = patch.get("value")
        if value is None:
            continue
        if patch.get("type") == "JSONPatch":
            operated = _operated(service, held, value)
            if operated is None:
                return None
            service, held = operated
            continue
        patched = _patched(service, value, PATCH_SPEC)
        if patched is None:
            return None
        # A merge patch that leaves no annotation may leave an empty object
        # or none, and one that names no annotations leaves what is there.
        held = bool(patched[1]) or (
            held and "annotations" not in _mapping(value.get("metadata"))
        )
        service = patched
    return service


def _nginx_patches(of_class: list[dict], of_gateway: list[dict]) -> list[dict] | None:
    """The patches of the NginxProxy of a Gateway laid over those of its
    class. None where the result is not evaluated.

    The controller decodes the one list over the other. An entry of the
    Gateway that holds a value takes the place of the entry of the class at
    its position. One without a value would keep the value of the class
    under a type of its own, which rests on how the JSON decoder of a Go
    release treats a list, so it establishes nothing.
    """
    if not of_gateway:
        return of_class
    for position, entry in enumerate(of_gateway[: len(of_class)]):
        if entry.get("value") is None and of_class[position].get("value") is not None:
            return None
    return of_gateway


def _operated(
    service: Service, held: bool, operations: Any
) -> tuple[Service, bool] | None:
    """A Service after the operations of a JSON patch, and whether its JSON
    then holds an annotations object. None when an operation fails, which
    makes the controller drop every patch, or is one the scan does not
    evaluate.

    held says whether the JSON is known to hold an annotations object. An
    operation that needs the object fails without it.
    """
    if not isinstance(operations, list):
        return None
    service_type, annotations, load_balancer_class, ranges = service
    annotations = dict(annotations)
    for operation in operations:
        if not isinstance(operation, dict):
            return None
        kind, path, value = (operation.get(key) for key in ("op", "path", "value"))
        # test, move, and copy read the Service, which is not modeled.
        if kind not in ("add", "replace", "remove") or not isinstance(path, str):
            return None
        writes = kind != "remove"
        if path == TYPE_PATH:
            # Writing the type that the Service has changes nothing.
            if not writes or value != service_type:
                return None
        elif path == CLASS_PATH:
            # Replacing or removing needs a class, and no Service holds one
            # that is no text.
            if kind != "add" and load_balancer_class is None:
                return None
            if writes and not isinstance(value, str):
                return None
            load_balancer_class = value if writes else None
        elif path == ANNOTATIONS_PATH:
            if kind != "add" and not held:
                return None
            if writes and not _strings(value):
                return None
            annotations, held = (dict(value), True) if writes else ({}, False)
        elif path.startswith(ANNOTATIONS_PATH + "/"):
            key = path[len(ANNOTATIONS_PATH) + 1 :]
            if not key or "/" in key or not held:
                return None
            # A JSON pointer writes a slash as ~1 and a tilde as ~0.
            key = key.replace("~1", "/").replace("~0", "~")
            if kind != "add" and key not in annotations:
                return None
            if not writes:
                del annotations[key]
            elif isinstance(value, str):
                annotations[key] = value
            else:
                return None
        else:
            return None
    return (service_type, annotations, load_balancer_class, ranges), held


def _strings(part: Any) -> bool:
    """Whether a value is an annotations object, which holds strings."""
    return isinstance(part, dict) and all(
        isinstance(value, str) for value in part.values()
    )


def _texts(part: Any) -> bool:
    """Whether a part of a patch holds annotations or labels and no more.

    A key that begins with $ is a directive of a strategic merge patch. The
    values are strings, and a null removes one. The API server refuses any
    other value, and the controller then drops the patch or the Service.
    """
    return isinstance(part, dict) and all(
        isinstance(key, str)
        and not key.startswith("$")
        and isinstance(value, str | None)
        for key, value in part.items()
    )


def _patched(
    service: Service, patch: Any, spec_parts: frozenset[str]
) -> Service | None:
    """A Service after a strategic merge patch or a JSON merge patch. None
    when the patch is no object or holds something the scan does not
    evaluate.

    In the parts that are read the two kinds of patch do the same: a value
    replaces what is there, and a null removes it. spec_parts are the parts
    of the spec that are read. The type is read beyond them where the patch
    names the one the Service has.
    """
    if not isinstance(patch, dict) or not patch.keys() <= {"metadata", "spec"}:
        return None
    # A part that is null removes what the controller set.
    metadata = patch.get("metadata", {})
    spec = patch.get("spec", {})
    if (
        not isinstance(metadata, dict)
        or not metadata.keys() <= PATCH_METADATA
        or not isinstance(spec, dict)
        or not spec.keys() <= spec_parts | {"type"}
    ):
        return None
    added = metadata.get("annotations", {})
    if not _texts(added) or not _texts(metadata.get("labels", {})):
        return None
    service_type, annotations, load_balancer_class, ranges = service
    if "type" not in spec_parts and spec.get("type", service_type) != service_type:
        return None
    annotations = {
        key: value
        for key, value in {**annotations, **added}.items()
        if value is not None
    }
    if not isinstance(spec.get("loadBalancerClass", ""), str):
        # A null removes the class, and no Service holds a class that is no
        # text: the patch is then dropped, or the Service not created. A
        # type that is null is none the scan knows, so it establishes
        # nothing either.
        return None
    return (
        spec.get("type", service_type),
        annotations,
        spec.get("loadBalancerClass", load_balancer_class),
        ranges,
    )


def _istio_service(
    class_ref: Any,
    gateway_ref: Any,
    namespace: str,
    class_name: str,
    own_annotations: dict,
    annotations: dict,
    resources: GatewayResources,
) -> Service | None:
    if class_ref is not None:
        # Istio reads no parameters on a class.
        return None
    config_maps = []
    defaults = resources.class_defaults.get(class_name, set())
    if defaults:
        # The order of two is not defined, and a namespace other than the
        # default can be the root namespace of an installation.
        if len(defaults) > 1 or {key[0] for key in defaults} != {ISTIO_ROOT_NAMESPACE}:
            return None
        config_maps.extend((CONFIG_MAP, *key) for key in defaults)
    if gateway_ref is not None:
        named = _config_map(_mapping(gateway_ref), namespace)
        if named is None:
            return None
        config_maps.append(named)
    service: Service | None = (
        own_annotations.get(ISTIO_SERVICE_TYPE, "LoadBalancer"),
        annotations,
        None,
        None,
    )
    for key in config_maps:
        config_map = _agreed(resources.settings.get(key))
        if config_map is None or service is None:
            return None
        if "patch" not in config_map:
            continue
        if not isinstance(config_map["patch"], str):
            return None
        try:
            patch = yaml.load(config_map["patch"], Loader=ManifestLoader)
        except (ValueError, RecursionError, yaml.YAMLError):
            return None
        service = _patched(service, patch, ISTIO_PATCH_SPEC)
    return service


def _built_exposure(
    service: Service | None,
    product: str,
    annotations: dict,
    own_annotations: dict,
    provider: str | None,
) -> Exposure | None:
    """The exposure of a Service that a controller builds for a Gateway.
    annotations are those of spec.infrastructure of the Gateway, and
    own_annotations those of the Gateway itself."""
    if service is None:
        return None
    service_type, service_annotations, load_balancer_class, source_ranges = service
    if service_type == "ClusterIP":
        # No address outside the cluster, whatever the provider.
        return Exposure(
            ExposureState.PRIVATE, f"{product} Gateway Service type ClusterIP"
        )
    if service_type != "LoadBalancer":
        # Reachability of a NodePort depends on node networking.
        return None
    if provider not in PROVIDERS:
        # Which annotation the cluster reads, and what it creates without
        # one, depends on the provider.
        return None
    if not annotations and (
        declared_schemes(own_annotations, (provider,))
        or load_balancer_scheme({}, own_annotations, provider) != "internet-facing"
    ):
        # Whether a controller copies the annotations of the Gateway itself
        # to the Service depends on its version and its settings, so one
        # that would change the load balancer says neither internal nor
        # public.
        return None
    scheme = load_balancer_scheme(
        {"loadBalancerClass": load_balancer_class}, service_annotations, provider
    )
    if scheme not in ("internal", "internet-facing"):
        return None
    exposure = (
        Exposure(
            ExposureState.PRIVATE, f"{product} Gateway Service with an internal scheme"
        )
        if scheme == "internal"
        else Exposure(
            ExposureState.PUBLIC,
            f"{product} Gateway Service without an internal scheme",
        )
    )
    # The field outweighs the annotation, as on a Service in the scan.
    limit = (
        ranges(source_ranges)
        if source_ranges
        else annotated(service_annotations, RANGES_ANNOTATION)
    )
    return exposure if limit is None else limit.limit(exposure)


def _controller_exposure(
    gateway_spec: dict,
    own_annotations: dict,
    namespace: str,
    class_name: str,
    resources: GatewayResources,
) -> Reached | None:
    """The exposure of the Service that a controller in the cluster creates
    for a Gateway. own_annotations are those of the Gateway itself, and
    namespace is its namespace."""
    declared = resources.classes.get(class_name) or [{}]
    controller = declared[0].get("controllerName")
    class_ref = declared[0].get("parametersRef")
    if (
        not isinstance(controller, str)
        or controller not in SERVICE_CONTROLLERS
        or any(spec.get("controllerName") != controller for spec in declared)
        or any(spec.get("parametersRef") != class_ref for spec in declared)
    ):
        return None
    infrastructure = _mapping(gateway_spec.get("infrastructure"))
    annotations = _mapping(infrastructure.get("annotations"))
    gateway_ref = infrastructure.get("parametersRef")
    if _items(gateway_spec.get("addresses")):
        return None
    if controller == ENVOY_CONTROLLER:
        built = _envoy_services(
            class_ref,
            gateway_ref,
            namespace,
            class_name,
            annotations,
            own_annotations,
            resources,
        )
    else:
        if controller == ISTIO_CONTROLLER:
            service = _istio_service(
                class_ref,
                gateway_ref,
                namespace,
                class_name,
                own_annotations,
                annotations,
                resources,
            )
        elif controller == CILIUM_CONTROLLER:
            service = _cilium_service(class_ref, gateway_ref, annotations, resources)
        else:
            service = _nginx_service(
                class_ref, gateway_ref, namespace, annotations, resources
            )
        built = [(service, annotations, own_annotations)]
    exposures = [
        _built_exposure(
            service,
            SERVICE_CONTROLLERS[controller],
            of_spec,
            of_itself,
            resources.provider,
        )
        for service, of_spec, of_itself in built
    ]
    # Releases that build different Services, and Gateways that give one
    # Service different annotations, have to agree on the exposure.
    if exposures[0] is None or any(exposure != exposures[0] for exposure in exposures):
        return None
    refused = _refused_ranges(class_ref, resources)
    return exposures[0], (refused,) if refused else ()


def _refused_ranges(class_ref: Any, resources: GatewayResources) -> str | None:
    """The addresses that the configuration of a Cilium class refuses."""
    if _mapping(class_ref).get("kind") != CILIUM_CONFIG:
        return None
    config = _settings(
        class_ref, CILIUM_CONFIG, _mapping(class_ref).get("namespace"), resources
    )
    if config is None or not config["refused"] or not config["ranges"]:
        return None
    return f"refuses source ranges {ranges(config['ranges']).text}"


def gateway_exposure(
    gateway_spec: dict,
    own_annotations: dict,
    namespace: str,
    resources: GatewayResources,
) -> Reached:
    """Where a Gateway is reached from, if that is established, and what its
    load balancer asks of a request besides.

    own_annotations are those of the Gateway itself, and namespace is its
    namespace.
    """
    class_name = gateway_spec.get("gatewayClassName")
    exposure = reached = None
    if not isinstance(class_name, str):
        return Exposure(ExposureState.UNKNOWN, EXPOSURE_UNKNOWN), ()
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
        reached = _aws_exposure(gateway_spec, namespace, class_name, resources)
    if exposure is not None:
        reached = exposure, ()
    return (
        reached
        # A class of a cloud provider is served by its controller, so a
        # class that a controller in the cluster serves is none of those.
        or _controller_exposure(
            gateway_spec, own_annotations, namespace, class_name, resources
        )
        or (Exposure(ExposureState.UNKNOWN, EXPOSURE_UNKNOWN), ())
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
    gateway_spec: dict,
) -> tuple[dict[Any, frozenset[str]], bool]:
    """The hostnames a parent serves a route under, each with what every
    listener that serves it asks of a connection, and whether any listener
    was undecided. gateway_spec is that of the Gateway behind the parent.

    spec is that of the Gateway or ListenerSet, in own_namespace. A route is
    attached when at least one of the listeners it names allows it. A
    hostname of the route that no such listener shares is ignored, and a
    route left without one is not attached.
    """
    hostnames: dict[Any, frozenset[str]] = {}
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
        asked = listener_restrictions(listener, gateway_spec)
        for host in served:
            hostnames[host] = hostnames.get(host, asked) & asked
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


def _reached(gateway: dict, namespace: str, resources: GatewayResources) -> Reached:
    metadata = _mapping(gateway["doc"].get("metadata"))
    return _read(
        gateway,
        "Gateway",
        lambda spec: gateway_exposure(
            spec, _mapping(metadata.get("annotations")), namespace, resources
        ),
    )


def gateway_nodes(resources: GatewayResources) -> list[Node]:
    """A node for each Gateway and ListenerSet, with where it is reached from
    and which namespaces can publish through it.

    A route is often kept in another repository than its Gateway, so what a
    Gateway admits shows here and not on a relationship.
    """
    nodes = []
    for (namespace, name), gateway in resources.gateways.items():
        metadata = _published(gateway, namespace, gateway, resources)
        nodes.append(_entry("gateway", namespace, name, gateway, metadata))
    for (namespace, name), held in resources.listener_sets.items():
        try:
            key, gateway = _set_gateway(
                _mapping(held["doc"].get("spec")), namespace, resources.gateways
            )
        except TypeError:
            key, gateway = None, None
        behind = key[0] if key else namespace
        metadata = _published(held, behind, gateway, resources)
        nodes.append(_entry("listener_set", namespace, name, held, metadata))
    return nodes


def _published(
    holder: dict, namespace: str, gateway: dict | None, resources: GatewayResources
) -> dict[str, Any]:
    """What the node of a Gateway or ListenerSet records. gateway is the one
    that the listeners are served by, in namespace.

    A shape that the API server refuses is an error only where a route rests
    on it. Here it publishes nothing.
    """
    metadata: dict[str, Any] = {"exposure": ExposureState.UNKNOWN.value}
    try:
        if gateway is not None:
            reached = _reached(gateway, namespace, resources)
            metadata["exposure"] = reached[0].state.value
        spec = _mapping(holder["doc"].get("spec"))
        metadata["listeners"] = listeners(spec)
        if holder is gateway:
            allowed = _mapping(spec.get("allowedListeners")).get("namespaces")
            sets = admitted_from(allowed, "None")
            if sets != "none":
                metadata["listener_sets_from"] = sets
    except (AttributeError, KeyError, TypeError, ValueError):
        metadata.setdefault("listeners", [])
    return metadata


def _entry(form: str, namespace: str, name: Any, held: dict, metadata: dict) -> Node:
    return Node(
        f"endpoint:{form}:{namespace}:{name}",
        NodeType.ENDPOINT,
        str(name),
        metadata,
        [Evidence(file=held["file"], resource_name=name)],
    )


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
        match, conditions = _matches(kind, rule)
        if kind in HTTP_KINDS:
            conditions += filter_restrictions(rule, namespace)
        for ref, mirrored, own in _backends(rule, kind in HTTP_KINDS, namespace):
            restrictions = {*conditions, *own}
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
                restrictions.add(NO_GRANT)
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
                (
                    f"workload:{target_namespace}:{name}",
                    " ".join(filter(None, words)),
                    frozenset(restrictions),
                )
            )

    unconfirmed = result.gaps[backend_gaps:]
    del result.gaps[backend_gaps:]
    # The API server drops the hostnames of a kind that has none.
    route_hostnames = [] if kind in HOSTLESS_KINDS else _items(spec.get("hostnames"))
    undecided: list[str] = []

    # A backend that several rules name in the same way is one relationship.
    calls = list(dict.fromkeys(calls))

    def serve(
        hostnames: dict[Any, frozenset[str]], reached: Reached, where: str
    ) -> None:
        exposure, of_balancer = reached
        limits.check_route(route, len(result.edges) + len(hostnames) * len(calls))
        for host, of_listener in hostnames.items():
            if host not in result.hostnames:
                result.hostnames.append(host)
            for target, text, restrictions in calls:
                result.edges.append(
                    Edge(
                        from_node=f"endpoint:{host}",
                        to_node=target,
                        type=EdgeType.CALLS,
                        evidence=[evidence],
                        reason=f"{text}; {where}",
                        exposure=exposure,
                        network_rule=NetworkRule.INGRESS,
                        restrictions=tuple(
                            sorted({*of_balancer, *of_listener, *restrictions})
                        ),
                    )
                )

    any_host = dict.fromkeys(route_hostnames or ["*"], frozenset())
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
        hostnames = any_host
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
                    {} if gateway is None else _mapping(gateway["doc"].get("spec")),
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
            reached = Exposure(ExposureState.UNKNOWN, absent), ()
            where = f"{where} absent from the scan"
        else:
            reached = _reached(gateway, gateway_key[0], resources)
            class_name = _mapping(gateway["doc"].get("spec")).get("gatewayClassName")
            # Ranges that are neither private nor every address are unknown as
            # well, but then the manifests say who gets in.
            if reached[0].state == ExposureState.UNKNOWN and (
                reached[0].basis == EXPOSURE_UNKNOWN or UNREAD in reached[0].basis
            ):
                result.gateways.append(gateway_key)
            where = f"{where} class {class_name or 'unspecified'}"
        serve(hostnames, reached, where)
    if defaults_absent:
        # The route asks to be published, and default Gateways are often
        # kept in another repository. One that is not in the scan cannot
        # reject the route.
        gap("k8s.route_gateway_unresolved", DEFAULT_GATEWAYS_ABSENT)
        serve(
            any_host,
            (Exposure(ExposureState.UNKNOWN, DEFAULT_GATEWAYS_ABSENT), ()),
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
