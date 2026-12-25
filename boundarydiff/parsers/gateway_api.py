"""Gateway API routes, read like Ingress rules.

A hostname of an HTTPRoute or GRPCRoute is an endpoint, and a Service backend
is a call to it. Whether the endpoint can be reached from the internet depends
on the Gateway the route attaches to and on the controller behind its class,
which the manifests do not establish, so the exposure of every call is unknown
and the Gateway is a coverage gap.

Two parts of the API are read in the cautious direction. A route is taken as
accepted by each Gateway it names: the namespaces and hostnames that a listener
allows are not evaluated. A reference that the scan cannot confirm, to a
Gateway, a Service, or across namespaces without a ReferenceGrant, is still a
call, with a gap.
"""

from dataclasses import dataclass, field
from typing import Any, Callable

from boundarydiff.model.boundary import (
    Edge,
    EdgeType,
    Evidence,
    Exposure,
    ExposureState,
)
from boundarydiff.model.coverage import CoverageGap

GATEWAY_GROUP = "gateway.networking.k8s.io"
ROUTE_KINDS = frozenset({"GRPCRoute", "HTTPRoute"})
EXPOSURE_UNKNOWN = "Gateway class or address scope not established"
GATEWAY_ABSENT = "Route parent Gateway is absent from the scan input"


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
    # Parent Gateways that the scan holds, as (namespace, name).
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


def _listener_hostnames(gateway_spec: dict, section: Any) -> list:
    """The hostnames a route without its own takes from the listeners."""
    listeners = [_mapping(item) for item in _items(gateway_spec.get("listeners"))]
    if section is not None:
        listeners = [item for item in listeners if item.get("name") == section]
    # A listener without a hostname, or no listener the scan can name, serves
    # every host.
    return [item.get("hostname") or "*" for item in listeners] or ["*"]


def route_graph(
    route: dict,
    gateways: dict[tuple[str, Any], dict],
    grants: dict[str, list[dict]],
    has_service: Callable[[Any, str], Any],
) -> RouteGraph:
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
            (ref.get("namespace") or namespace, ref.get("name"), ref.get("sectionName"))
        )
    if not parents:
        # No Gateway serves the route, so it is a way to nothing.
        return result

    calls = []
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
            # The word ingress marks the call as a way in. Risk scoring reads
            # that from the reason, as it does for an Ingress rule.
            calls.append(
                (
                    f"workload:{target_namespace}:{name}",
                    f"{kind} ingress {match} {'mirrored ' if mirrored else ''}"
                    f"to port {ref.get('port')}",
                )
            )

    route_hostnames = _items(spec.get("hostnames"))
    for gateway_namespace, gateway_name, section in parents:
        gateway = gateways.get((gateway_namespace, gateway_name))
        where = f"Gateway {gateway_namespace}/{gateway_name}"
        if gateway is None:
            gap("k8s.route_gateway_unresolved", GATEWAY_ABSENT)
            exposure = Exposure(ExposureState.UNKNOWN, GATEWAY_ABSENT)
            where = f"{where} absent from the scan"
            hostnames = route_hostnames or ["*"]
        else:
            result.gateways.append((gateway_namespace, gateway_name))
            gateway_spec = _mapping(gateway["doc"].get("spec"))
            exposure = Exposure(ExposureState.UNKNOWN, EXPOSURE_UNKNOWN)
            where = (
                f"{where} class {gateway_spec.get('gatewayClassName') or 'unspecified'}"
            )
            hostnames = route_hostnames or _listener_hostnames(gateway_spec, section)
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
                    )
                )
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
