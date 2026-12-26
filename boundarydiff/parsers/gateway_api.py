"""Gateway API routes, read like Ingress rules.

A hostname of an HTTPRoute or GRPCRoute is an endpoint, and a Service backend
is a call to it.

A route is served by the listeners of its Gateway that allow it, by its
namespace, its kind, and its hostnames, as the API defines. A route that no
listener allows adds nothing. Where the scan cannot tell, because the labels
of a namespace are not in it, the route is served, with a gap.

Whether an endpoint can be reached from the internet depends on the
controller behind the class of the Gateway. A class establishes it only where
its load balancer is documented and the scan is told the provider of the
cluster. Otherwise the exposure of the call is unknown and the Gateway is a
coverage gap. A wrong private is the dangerous error, so nothing is inferred
from a name that only looks like one.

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

GATEWAY_GROUP = "gateway.networking.k8s.io"
ROUTE_KINDS = frozenset({"GRPCRoute", "HTTPRoute"})
EXPOSURE_UNKNOWN = "Gateway class or address scope not established"
GATEWAY_ABSENT = "Route parent Gateway is absent from the scan input"
ATTACHMENT_UNRESOLVED = (
    "Gateway listener selects namespaces by label and the labels of the "
    "route namespace are not in the scan input"
)
# Listener protocols that the API defines and that carry no HTTP, so a
# listener of one takes no HTTPRoute or GRPCRoute unless it lists the kind.
# Any other protocol belongs to an implementation and is not ruled out.
NON_HTTP_PROTOCOLS = frozenset({"TCP", "TLS", "UDP"})
# The controller of the Gateway classes that GKE installs, and where the load
# balancer of each class is reached from, as the GKE documentation of its
# GatewayClass capabilities describes them: an internal class is reached from
# the VPC network and the networks connected to it, an external one from the
# internet. The class fixes the load balancer, so nothing on the Gateway
# changes it. The mesh classes are not ways in and are left out.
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
}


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


def _backends(rule: dict) -> list[tuple[dict, bool]]:
    """The backends of a rule, and whether each only receives a mirror."""
    backends = [(_mapping(ref), False) for ref in _items(rule.get("backendRefs"))]
    mirrors = []
    for holder in (rule, *(ref for ref, _ in backends)):
        for item in map(_mapping, _items(holder.get("filters"))):
            mirror = _mapping(item.get("requestMirror")).get("backendRef")
            if mirror is not None:
                mirrors.append((_mapping(mirror), True))
    return [*backends, *mirrors]


def gateway_exposure(
    class_name: Any, provider: str | None, classes: dict[Any, set]
) -> Exposure:
    """Where a Gateway of a class is reached from, if that is established.

    classes holds the controllers of the GatewayClass manifests in the scan.
    A class of a documented name that another controller serves is not the
    documented one.
    """
    if provider == "gke" and isinstance(class_name, str):
        state = GKE_CLASSES.get(class_name)
        if state is not None and classes.get(class_name, {GKE_CONTROLLER}) == {
            GKE_CONTROLLER
        }:
            return Exposure(state, f"GKE Gateway class {class_name}")
    return Exposure(ExposureState.UNKNOWN, EXPOSURE_UNKNOWN)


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
    return listener.get("protocol") not in NON_HTTP_PROTOCOLS


def _allows_namespace(
    listener: dict,
    gateway_namespace: str,
    route_namespace: str,
    namespace_labels: dict[str, dict],
) -> bool | None:
    """Whether a listener takes routes of a namespace. None is undecided."""
    namespaces = _mapping(_mapping(listener.get("allowedRoutes")).get("namespaces"))
    source = namespaces.get("from")
    if source is None or source == "Same":
        # The default of the API.
        return route_namespace == gateway_namespace
    if source == "All":
        return True
    if source == "None":
        return False
    if source != "Selector":
        raise ValueError("unknown Gateway listener namespace setting")
    if namespaces.get("selector") is None:
        # A selector that is not there selects nothing.
        return False
    labels = {
        **namespace_labels.get(route_namespace, {}),
        # Every namespace carries its name as this label.
        NAMESPACE_NAME_LABEL: route_namespace,
    }
    return selector_matches(
        labels, _mapping(namespaces["selector"]), route_namespace in namespace_labels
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
    gateway_namespace: str,
    gateway_spec: dict,
    section: Any,
    port: Any,
    namespace_labels: dict[str, dict],
) -> tuple[list, bool]:
    """The hostnames a Gateway serves a route under, and whether any listener
    was undecided.

    A route is attached when at least one of the listeners it names allows
    it. A hostname of the route that no such listener shares is ignored, and
    a route left without one is not attached.
    """
    hostnames: list = []
    undecided = False
    for listener in map(_mapping, _items(gateway_spec.get("listeners"))):
        if section is not None and listener.get("name") != section:
            continue
        if port is not None and listener.get("port") != port:
            continue
        if not _allows_kind(listener, route_kind):
            continue
        allowed = _allows_namespace(
            listener, gateway_namespace, route_namespace, namespace_labels
        )
        if allowed is False:
            continue
        served = _served_hostnames(listener, route_hostnames)
        if served and allowed is None:
            undecided = True
        hostnames.extend(served)
    return hostnames, undecided


def route_graph(
    route: dict,
    gateways: dict[tuple[str, Any], dict],
    grants: dict[str, list[dict]],
    has_service: Callable[[Any, str], Any],
    namespace_labels: dict[str, dict],
    gateway_classes: dict[Any, set],
    provider: str | None = None,
) -> RouteGraph:
    """What a route adds. provider is the cloud provider of the cluster."""
    kind = route["kind"]
    namespace = route["namespace"]
    spec = _mapping(route["doc"].get("spec"))
    evidence = Evidence(file=route["file"], resource_name=route["name"])
    result = RouteGraph()

    def gap(code: str, message: str) -> None:
        result.gaps.append(CoverageGap(code, route["file"], route["name"], message))

    parents = []
    for ref in map(_mapping, _items(spec.get("parentRefs"))):
        group = GATEWAY_GROUP if ref.get("group") is None else ref.get("group")
        if group != GATEWAY_GROUP or (ref.get("kind") or "Gateway") != "Gateway":
            # A Service parent is a mesh route, which is not a way in.
            gap("k8s.route_parent_unmodeled", "Route parent is not a Gateway")
            continue
        parents.append(
            (
                ref.get("namespace") or namespace,
                ref.get("name"),
                ref.get("sectionName"),
                ref.get("port"),
            )
        )
    if not parents:
        # No Gateway serves the route, so it is a way to nothing.
        return result

    calls = []
    # What the scan cannot confirm of the backends. It counts only if a
    # Gateway serves the route, since nothing reaches them otherwise.
    backend_gaps = len(result.gaps)
    for rule in map(_mapping, _items(spec.get("rules"))):
        match = _matches(kind, rule)
        for ref, mirrored in _backends(rule):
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
                grants.get(target_namespace, []), kind, namespace, name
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
            calls.append(
                (
                    f"workload:{target_namespace}:{name}",
                    f"{kind} ingress {match} {'mirrored ' if mirrored else ''}"
                    f"to port {ref.get('port')}",
                )
            )

    unconfirmed = result.gaps[backend_gaps:]
    del result.gaps[backend_gaps:]
    route_hostnames = _items(spec.get("hostnames"))
    undecided = False
    for gateway_namespace, gateway_name, section, port in parents:
        gateway = gateways.get((gateway_namespace, gateway_name))
        where = f"Gateway {gateway_namespace}/{gateway_name}"
        if gateway is None:
            gap("k8s.route_gateway_unresolved", GATEWAY_ABSENT)
            exposure = Exposure(ExposureState.UNKNOWN, GATEWAY_ABSENT)
            where = f"{where} absent from the scan"
            hostnames = route_hostnames or ["*"]
        else:
            try:
                gateway_spec = _mapping(gateway["doc"].get("spec"))
                hostnames, unsure = _attachment(
                    kind,
                    namespace,
                    route_hostnames,
                    gateway_namespace,
                    gateway_spec,
                    section,
                    port,
                    namespace_labels,
                )
            except (AttributeError, KeyError, TypeError, ValueError) as exc:
                # The shape that cannot be read is in the manifest of the
                # Gateway, not in that of the route.
                raise ValueError(
                    f"{gateway['file']}: invalid Gateway listener"
                ) from exc
            if not hostnames:
                # No listener serves the route, so this Gateway is no way in
                # for it.
                continue
            undecided = undecided or unsure
            class_name = gateway_spec.get("gatewayClassName")
            exposure = gateway_exposure(class_name, provider, gateway_classes)
            if exposure.state == ExposureState.UNKNOWN:
                result.gateways.append((gateway_namespace, gateway_name))
            where = f"{where} class {class_name or 'unspecified'}"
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
    if result.hostnames:
        result.gaps.extend(unconfirmed)
    if undecided:
        gap("k8s.route_attachment_unresolved", ATTACHMENT_UNRESOLVED)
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
