"""Resources of other projects.

An OpenShift Route and an Istio VirtualService are read as an entry whose
exposure is unknown, because the router or the gateway in front of them is not
in the manifests. Any other resource is recorded by a digest of its content,
so that a change of it shows although nothing of it is evaluated.
"""

import hashlib
import json
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from boundarydiff.model.boundary import (
    Edge,
    EdgeType,
    Evidence,
    Exposure,
    ExposureState,
    NetworkRule,
)
from boundarydiff.model.coverage import CoverageGap
from boundarydiff.parsers.plain import plain
from boundarydiff.parsers.route_restrictions import NO_TRAFFIC, items, mapping
from boundarydiff.parsers.source_ranges import ranges

POLICY_PREFIX = "boundary:unevaluated_policy:"
ENTRY_PREFIX = "endpoint:unread:"
ROUTE = "Route"
VIRTUAL_SERVICE = "VirtualService"
# The entries that are read, with the group that serves each.
ENTRY_GROUPS = {ROUTE: "route.openshift.io", VIRTUAL_SERVICE: "networking.istio.io"}
# Policies that only restrict what a pod or a route takes, or what a pod may
# reach. They cannot open what the scan reports as closed, so one is recorded
# and is no gap.
RESTRICTING_KINDS = {
    "AuthorizationPolicy": "security.istio.io",
    "EgressFirewall": "k8s.ovn.org",
    "EgressNetworkPolicy": "network.openshift.io",
    "PeerAuthentication": "security.istio.io",
    "RequestAuthentication": "security.istio.io",
    "SecurityPolicy": "gateway.envoyproxy.io",
}
# What the digest leaves out: a new version, label or status changes nothing
# that the resource does.
OUTSIDE_CONTENT = frozenset({"apiVersion", "kind", "metadata", "status"})
MESH = "mesh"
# The parts of a match that are no condition besides the path or the host.
SHOWN_IN_MATCH = frozenset({"gateways", "ignoreUriCase", "name", "sniHosts", "uri"})
ALLOWLISTS = (
    "haproxy.router.openshift.io/ip_allowlist",
    "haproxy.router.openshift.io/ip_whitelist",
)


def content_digest(doc: dict) -> str:
    content = {key: doc[key] for key in doc if key not in OUTSIDE_CONTENT}
    try:
        text = json.dumps(plain(content), sort_keys=True)
    except ValueError:
        # It holds itself or is nested too deeply, and no cluster takes it.
        return "unreadable"
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def record_id(
    prefix: str, kind: str, group: str | None, metadata: Any, namespaced: bool
) -> tuple[str, str] | None:
    """The node ID and the name of a resource that is not read. None for one
    without a name that a cluster would take."""
    if not isinstance(metadata, dict):
        return None
    name, namespace = metadata.get("name"), metadata.get("namespace")
    if namespace is None:
        namespace = "default"
    if not isinstance(name, str) or not name or not isinstance(namespace, str):
        return None
    of_group = f".{group}" if group else ""
    scope = f"{namespace}:" if namespaced else ""
    return f"{prefix}{kind}{of_group}:{scope}{name}", name


@dataclass
class EntryGraph:
    hosts: list[str] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    gaps: list[CoverageGap] = field(default_factory=list)


@dataclass(frozen=True)
class Backend:
    """A Service behind an entry. None as its name where it is no Service."""

    service: tuple[str, str] | None
    reason: str
    restrictions: frozenset[str] = frozenset()
    evidence: tuple[Evidence, ...] = ()


def _entry_graph(
    entry: dict,
    hosts: list[str],
    backends: Iterable[Backend],
    basis: str,
    has_service: Callable[[str, str], Any],
) -> EntryGraph:
    graph = EntryGraph(hosts)

    def gap(code: str, message: str) -> None:
        graph.gaps.append(CoverageGap(code, entry["file"], entry["name"], message))

    gap("k8s.route_exposure_unknown", basis)
    own = Evidence(file=entry["file"], resource_name=entry["name"])
    for backend in backends:
        if backend.service is None:
            gap(
                "k8s.route_backend_unmodeled",
                f"{entry['kind']} backend does not reference a Service",
            )
            continue
        name, namespace = backend.service
        if not has_service(name, namespace):
            gap(
                "k8s.route_service_unresolved",
                f"{entry['kind']} backend Service is absent from the scan input",
            )
        graph.edges.extend(
            Edge(
                from_node=f"endpoint:{host}",
                to_node=f"workload:{namespace}:{name}",
                type=EdgeType.CALLS,
                evidence=[own, *backend.evidence],
                reason=backend.reason,
                exposure=Exposure(ExposureState.UNKNOWN, basis),
                network_rule=NetworkRule.INGRESS,
                restrictions=tuple(sorted(backend.restrictions)),
            )
            for host in hosts
        )
    return graph


def _text(value: Any) -> str:
    if not isinstance(value, str):
        raise TypeError("expected a text")
    return value


def route_entry(entry: dict, has_service: Callable[[str, str], Any]) -> EntryGraph:
    """What an OpenShift Route publishes."""
    spec = mapping(entry["doc"].get("spec"))
    # The router makes up the host of a Route without one.
    host = _text(spec.get("host") or "*")
    if spec.get("wildcardPolicy") == "Subdomain" and "." in host:
        host = "*." + host.split(".", 1)[1]
    annotations = mapping(entry["doc"]["metadata"].get("annotations"))
    allowed = next((annotations[key] for key in ALLOWLISTS if key in annotations), "")
    sources = ranges(str(allowed).split())
    # The router ignores a list that it cannot read.
    limits = {f"sources {sources.text}"} if sources.blocks else set()
    port = mapping(spec.get("port")).get("targetPort", "any")
    reason = f"OpenShift Route {spec.get('path') or '/'} to port {port}"
    backends = []
    for ref in map(mapping, [spec.get("to"), *items(spec.get("alternateBackends"))]):
        name = ref.get("name")
        named = isinstance(name, str) and name and ref.get("kind", "Service")
        idle = {NO_TRAFFIC} if ref.get("weight") == 0 else set()
        backends.append(
            Backend(
                (name, entry["namespace"]) if named == "Service" else None,
                reason,
                frozenset(limits | idle),
            )
        )
    return _entry_graph(
        entry,
        [host],
        backends,
        "Router of an OpenShift Route not established",
        has_service,
    )


def _destination(value: Any, namespace: str) -> tuple[str, str] | None:
    """The Service that the host of a destination names."""
    host = mapping(value).get("host")
    if not isinstance(host, str) or not host:
        return None
    labels = host.split(".")
    if len(labels) == 1:
        return host, namespace
    if len(labels) == 2 or labels[2] == "svc":
        return labels[0], labels[1]
    return None


def _port(value: Any) -> Any:
    return mapping(mapping(value).get("port")).get("number", "any")


def _reached_matches(rule: dict) -> list[dict] | None:
    """The matches of a rule that hold for a gateway, and None for a rule of
    the mesh alone."""
    matches = [mapping(match) for match in items(rule.get("match"))]
    reached = [
        match
        for match in matches
        if not items(match.get("gateways")) or set(match["gateways"]) != {MESH}
    ]
    return None if matches and not reached else reached


def _paths(matches: list[dict]) -> str:
    texts = set()
    for match in matches or [{}]:
        uri = mapping(match.get("uri"))
        texts.update(f"{form} {value}" for form, value in uri.items())
        if not uri:
            texts.add("/")
    return ", ".join(sorted(texts))


def _conditions(matches: list[dict]) -> frozenset[str]:
    """What every request has to meet besides its path. The value of a header
    can be a shared secret, so only a digest is told."""
    asked = [
        {key: match[key] for key in match if key not in SHOWN_IN_MATCH}
        for match in matches
    ]
    if not asked or not all(asked):
        return frozenset()
    texts = sorted(json.dumps(plain(item), sort_keys=True) for item in asked)
    digest = hashlib.sha256("\n".join(texts).encode()).hexdigest()[:12]
    names = ", ".join(sorted({str(key) for item in asked for key in item}))
    return frozenset({f"match on {names} sha256:{digest}"})


def _http_backends(
    rules: list,
    namespace: str,
    delegates: dict[tuple[str, str], dict],
    outer: Backend | None = None,
) -> Iterator[Backend]:
    """The Services behind the HTTP rules of a VirtualService. outer is the
    rule that hands over to these, with its paths as the reason."""
    for rule in map(mapping, rules):
        matches = _reached_matches(rule)
        if matches is None:
            continue
        held = _conditions(matches) | (outer.restrictions if outer else frozenset())
        evidence = outer.evidence if outer else ()
        paths = outer.reason if outer and not matches else _paths(matches)
        reason = f"Istio VirtualService http {paths}"
        ref = mapping(rule.get("delegate"))
        if ref:
            key = (ref.get("namespace") or namespace, ref.get("name"))
            inner = delegates.get(key) if outer is None else None
            if inner is None:
                yield Backend(None, reason)
                continue
            yield from _http_backends(
                items(mapping(inner["doc"].get("spec")).get("http")),
                inner["namespace"],
                delegates,
                Backend(
                    None,
                    paths,
                    held,
                    (Evidence(file=inner["file"], resource_name=inner["name"]),),
                ),
            )
        routes = [mapping(route) for route in items(rule.get("route"))]
        for route in routes:
            # The only destination takes every request, whatever its weight.
            idle = len(routes) > 1 and route.get("weight") == 0
            target = route.get("destination")
            yield Backend(
                _destination(target, namespace),
                f"{reason} to port {_port(target)}",
                held | ({NO_TRAFFIC} if idle else set()),
                evidence,
            )
        mirrors = [mapping(item) for item in items(rule.get("mirrors"))]
        copied = [mirror.get("destination") for mirror in mirrors]
        for target in [*([rule["mirror"]] if rule.get("mirror") else []), *copied]:
            yield Backend(
                _destination(target, namespace),
                f"{reason} mirrored to port {_port(target)}",
                held,
                evidence,
            )


def _stream_backends(spec: dict, protocol: str, namespace: str) -> Iterator[Backend]:
    for rule in map(mapping, items(spec.get(protocol))):
        matches = _reached_matches(rule)
        if matches is None:
            continue
        for route in map(mapping, items(rule.get("route"))):
            target = route.get("destination")
            yield Backend(
                _destination(target, namespace),
                f"Istio VirtualService {protocol} to port {_port(target)}",
                _conditions(matches),
            )


def delegates_of(entries: Iterable[dict]) -> dict[tuple[str, str], dict]:
    """The VirtualServices that only others hand over to: those without a
    host."""
    return {
        (entry["namespace"], entry["name"]): entry
        for entry in entries
        if entry["kind"] == VIRTUAL_SERVICE
        and not mapping(entry["doc"].get("spec")).get("hosts")
    }


def named_delegates(entries: Iterable[dict]) -> set[tuple[str, Any]]:
    return {
        (ref.get("namespace") or entry["namespace"], ref.get("name"))
        for entry in entries
        if entry["kind"] == VIRTUAL_SERVICE
        for rule in items(mapping(entry["doc"].get("spec")).get("http"))
        if (ref := mapping(mapping(rule).get("delegate")))
    }


def virtual_service_entry(
    entry: dict,
    has_service: Callable[[str, str], Any],
    delegates: dict[tuple[str, str], dict],
) -> EntryGraph | None:
    """What an Istio VirtualService publishes, and None for one that no
    gateway serves."""
    spec = mapping(entry["doc"].get("spec"))
    if set(items(spec.get("gateways"))) <= {MESH}:
        return None
    hosts = [_text(host) for host in items(spec.get("hosts"))]
    namespace = entry["namespace"]
    backends = [
        *_http_backends(items(spec.get("http")), namespace, delegates),
        *_stream_backends(spec, "tls", namespace),
        *_stream_backends(spec, "tcp", namespace),
    ]
    return _entry_graph(
        entry,
        hosts,
        backends,
        "Gateway of an Istio VirtualService not established",
        has_service,
    )
