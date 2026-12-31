"""What a Kubernetes Service sends its traffic to."""

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from boundarydiff.model.boundary import (
    SERVICE_BACKEND,
    Edge,
    EdgeType,
    Evidence,
    Exposure,
    ExposureState,
    Node,
    NodeType,
)
from boundarydiff.model.coverage import CoverageGap
from boundarydiff.parsers import limits
from boundarydiff.parsers.network_policy import Workload, cidr_peer
from boundarydiff.parsers.plain import plain

SERVICE_NAME_LABEL = "kubernetes.io/service-name"
UNRESOLVED = "k8s.service_backend_unresolved"
# The states that a way into a Service can have, from the least open.
REACHED = {
    ExposureState.PRIVATE: "Service is reached from a private network",
    ExposureState.UNKNOWN: "Service has a way in whose exposure is not established",
    ExposureState.PUBLIC: "Service is reached from the public internet",
}
OPENNESS = {state: rank for rank, state in enumerate(REACHED)}


def service_record(spec: dict) -> dict[str, Any]:
    """What the node of a Service says of its pods, so that a change of it
    shows also where the scan holds none of them."""
    ports = []
    for port in spec.get("ports") or []:
        text = f"{port.get('port')}/{port.get('protocol') or 'TCP'}"
        target = port.get("targetPort")
        same = target is None or target == port.get("port")
        ports.append(text if same else f"{text} to {target}")
    return {"selector": plain(spec.get("selector") or {}), "ports": sorted(ports)}


def _addresses(kind: str, doc: dict) -> list[str]:
    if kind == "Endpoints":
        found = [
            address.get("ip")
            for subset in doc.get("subsets") or []
            for address in subset.get("addresses") or []
        ]
    else:
        found = [
            address
            for endpoint in doc.get("endpoints") or []
            for address in endpoint.get("addresses") or []
        ]
    if not all(isinstance(address, str) for address in found):
        raise ValueError("expected the addresses of a Service as text")
    return found


@dataclass
class _Declared:
    evidence: Evidence
    namespace: str
    name: str
    spec: dict

    @property
    def node_id(self) -> str:
        return f"workload:{self.namespace}:{self.name}"


@dataclass
class _Addresses:
    evidence: Evidence
    nodes: list[Node]


@dataclass
class ServiceBackends:
    """The Services of a scan, and the addresses that are declared for them."""

    services: list[_Declared] = field(default_factory=list)
    # By namespace and name of the Service.
    endpoints: dict[tuple[str, Any], list[_Addresses]] = field(default_factory=dict)
    slices: dict[tuple[str, Any], list[_Addresses]] = field(default_factory=dict)
    gaps: list[CoverageGap] = field(default_factory=list)

    def add_service(self, evidence: Evidence, namespace: str, doc: dict) -> None:
        self.services.append(
            _Declared(
                evidence, namespace, evidence.resource_name, doc.get("spec") or {}
            )
        )

    def add_addresses(
        self, kind: str, evidence: Evidence, namespace: str, doc: dict
    ) -> None:
        """Read an Endpoints or an EndpointSlice."""
        hosts = kind == "EndpointSlice" and doc.get("addressType") == "FQDN"
        nodes = [
            self._host(address, evidence) if hosts else cidr_peer({"cidr": address})[0]
            for address in _addresses(kind, doc)
        ]
        if kind == "Endpoints":
            held, name = self.endpoints, evidence.resource_name
        else:
            labels = (doc.get("metadata") or {}).get("labels") or {}
            held, name = self.slices, labels.get(SERVICE_NAME_LABEL)
            if not isinstance(name, str):
                # It belongs to no Service, so nothing is sent to it.
                return
        held.setdefault((namespace, name), []).append(_Addresses(evidence, nodes))

    def _gap(self, code: str, evidence: Evidence, message: str) -> None:
        self.gaps.append(
            CoverageGap(code, evidence.file, evidence.resource_name, message)
        )

    def _host(self, name: str, evidence: Evidence) -> Node:
        host = name.rstrip(".").lower()
        if host in ("public", "private") or ":" in host:
            self._gap(
                "k8s.node_id_collision",
                evidence,
                "Host that a Service stands for is merged with a reserved endpoint ID",
            )
        return Node(f"endpoint:{host}", NodeType.ENDPOINT, host)

    def relate(
        self, workloads: Iterable[Workload], edges: Iterable[Edge]
    ) -> tuple[list[Node], list[Edge]]:
        """The relationships of each Service to the pods that it selects and
        the addresses that are declared for it, and the nodes of the latter.

        Whoever reaches the Service reaches these, so a relationship has the
        exposure of the widest of edges that lead to the Service.
        """
        pods: dict[tuple[str, Any, Any], list[Workload]] = {}
        unsure: dict[str, list[Workload]] = {}
        for workload in workloads:
            if not isinstance(workload.labels, dict) or not workload.complete_labels:
                unsure.setdefault(workload.namespace, []).append(workload)
                continue
            for key, value in workload.labels.items():
                if isinstance(value, str):
                    held = pods.setdefault((workload.namespace, key, value), [])
                    held.append(workload)
        state_of: dict[str, ExposureState] = {}
        for edge in edges:
            if edge.exposure is not None:
                state = state_of.get(edge.to_node, ExposureState.PRIVATE)
                state_of[edge.to_node] = max(
                    state, edge.exposure.state, key=OPENNESS.__getitem__
                )

        nodes: list[Node] = []
        related: list[Edge] = []

        def relate(service: _Declared, target: str, evidence: Evidence) -> None:
            if target == service.node_id:
                # A workload and the Service of its name are one node.
                return
            state = state_of.get(service.node_id)
            related.append(
                Edge(
                    from_node=service.node_id,
                    to_node=target,
                    type=EdgeType.CALLS,
                    evidence=[evidence],
                    reason=SERVICE_BACKEND,
                    exposure=Exposure(state, REACHED[state]) if state else None,
                )
            )
            limits.check_services(service.evidence, len(related))

        declared = {(service.namespace, service.name) for service in self.services}
        for service in self.services:
            spec = service.spec
            place = service.namespace, service.name
            if spec.get("type") == "ExternalName":
                name = spec.get("externalName")
                if isinstance(name, str) and name:
                    node = self._host(name, service.evidence)
                    nodes.append(node)
                    relate(service, node.id, service.evidence)
                continue
            selector = spec.get("selector")
            for workload in self._selected(service, pods, unsure):
                relate(service, workload.id, service.evidence)
            found = list(self.slices.get(place, ()))
            if not selector:
                # The control plane writes the Endpoints of any other.
                found += self.endpoints.get(place, ())
                if not found:
                    self._gap(
                        UNRESOLVED,
                        service.evidence,
                        "Service has no selector, and the scan holds no addresses "
                        "for it",
                    )
            for addresses in found:
                nodes.extend(addresses.nodes)
                for node in addresses.nodes:
                    relate(service, node.id, addresses.evidence)
        for held in (self.endpoints, self.slices):
            for place, records in held.items():
                if place not in declared:
                    for record in records:
                        self._gap(
                            UNRESOLVED,
                            record.evidence,
                            "Service of these addresses is absent from the scan input",
                        )
        return nodes, related

    def _selected(
        self,
        service: _Declared,
        pods: dict[tuple[str, Any, Any], list[Workload]],
        unsure: dict[str, list[Workload]],
    ) -> list[Workload]:
        selector = service.spec.get("selector")
        if not selector or not isinstance(selector, dict):
            return []
        # The label that the fewest pods carry leaves the least to compare.
        candidates = min(
            (
                pods.get((service.namespace, key, value), [])
                for key, value in selector.items()
                if isinstance(value, str)
            ),
            key=len,
            default=[],
        )
        selected = [
            workload
            for workload in candidates
            if all(workload.labels.get(key) == value for key, value in selector.items())
        ]
        doubtful = False
        for workload in unsure.get(service.namespace, ()):
            labels = workload.labels if isinstance(workload.labels, dict) else {}
            if all(labels.get(key) == value for key, value in selector.items()):
                selected.append(workload)
            elif all(
                labels.get(key, value) == value for key, value in selector.items()
            ):
                doubtful = True
        if doubtful:
            self._gap(
                UNRESOLVED,
                service.evidence,
                "Service may select pods whose labels the manifests do not show",
            )
        return selected
