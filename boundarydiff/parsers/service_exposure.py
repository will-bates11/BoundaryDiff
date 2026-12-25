"""Exposure of a Kubernetes Service outside its cluster."""

from typing import Any

from boundarydiff.model.boundary import (
    Edge,
    EdgeType,
    Evidence,
    Exposure,
    ExposureState,
)
from boundarydiff.model.coverage import CoverageGap
from boundarydiff.parsers.network_policy import cidr_peer

AWS = "service.beta.kubernetes.io/aws-load-balancer-"
# Annotation -> the values that declare an internal and an external balancer.
SCHEME_ANNOTATIONS = {
    AWS + "scheme": ({"internal"}, {"internet-facing"}),
    AWS + "internal": ({"true"}, {"false"}),
    "service.beta.kubernetes.io/azure-load-balancer-internal": ({"true"}, {"false"}),
    "networking.gke.io/load-balancer-type": ({"internal"}, {"external"}),
    "cloud.google.com/load-balancer-type": ({"internal"}, {"external"}),
}
PUBLIC = ("endpoint:public", "public")


def _load_balancer_scheme(spec: dict, annotations: dict) -> str:
    declared = set()
    for annotation, (internal, external) in SCHEME_ANNOTATIONS.items():
        if annotation not in annotations:
            continue
        value = str(annotations[annotation]).strip().lower()
        declared.add(
            "internal"
            if value in internal
            else "internet-facing" if value in external else "unknown"
        )
    if len(declared) == 1:
        return declared.pop()
    if declared:
        # Contradictory declarations do not establish a scheme.
        return "unknown"
    # A dedicated controller chooses its own default, which for the AWS Load
    # Balancer Controller is internal. Without one, cloud providers create an
    # external balancer.
    if spec.get("loadBalancerClass") or str(
        annotations.get(AWS + "type", "")
    ).lower() in ("external", "nlb-ip"):
        return "unknown"
    return "internet-facing"


def service_exposure(
    doc: dict[str, Any], namespace: str, name: str, file_path: str
) -> tuple[list[tuple[str, str]], list[Edge], list[CoverageGap]]:
    """Relationships that reach a Service from outside the cluster.

    Returns the source endpoints as (node ID, name), the relationships, and
    coverage gaps. Exposure that the manifest does not establish is reported
    as unknown instead of being assumed private, so a policy can refuse it.
    """
    spec = doc.get("spec") or {}
    annotations = (doc.get("metadata") or {}).get("annotations") or {}
    target = f"workload:{namespace}:{name}"
    ports = ", ".join(
        sorted(
            f"{port.get('port')}/{port.get('protocol', 'TCP')}"
            for port in spec.get("ports") or []
        )
    )
    sources: list[tuple[str, str]] = []
    edges: list[Edge] = []
    gaps: list[CoverageGap] = []

    def expose(source: tuple[str, str], exposure: Exposure, description: str) -> None:
        sources.append(source)
        edges.append(
            Edge(
                from_node=source[0],
                to_node=target,
                type=EdgeType.CALLS,
                evidence=[Evidence(file=file_path, resource_name=name)],
                reason=f"{description} exposes ports {ports or 'none declared'}",
                exposure=exposure,
            )
        )

    def unknown(description: str, basis: str) -> None:
        gaps.append(CoverageGap("k8s.service_exposure_unknown", file_path, name, basis))
        expose(PUBLIC, Exposure(ExposureState.UNKNOWN, basis), description)

    service_type = spec.get("type") or "ClusterIP"
    if service_type == "LoadBalancer":
        description = "Service type LoadBalancer"
        scheme = _load_balancer_scheme(spec, annotations)
        ranges = spec.get("loadBalancerSourceRanges") or []
        if scheme == "unknown":
            unknown(description, "Service load balancer scheme is not established")
        elif scheme == "internet-facing" and ranges:
            for cidr in ranges:
                if not isinstance(cidr, str):
                    raise ValueError("Service loadBalancerSourceRanges must be CIDRs")
                peer = cidr_peer({"cidr": cidr})
                if peer is not None:
                    node, scope, exposure = peer
                    expose(
                        (node.id, node.name),
                        Exposure(
                            exposure.state, f"Service loadBalancerSourceRanges {scope}"
                        ),
                        description,
                    )
        elif scheme == "internet-facing":
            expose(
                PUBLIC,
                Exposure(
                    ExposureState.PUBLIC,
                    "Service type LoadBalancer without an internal scheme",
                ),
                description,
            )
    elif service_type == "NodePort":
        unknown(
            "Service type NodePort",
            "Service type NodePort is reachable on node addresses",
        )
    if spec.get("externalIPs"):
        unknown(
            "Service externalIPs",
            "Service externalIPs accept traffic addressed to them",
        )
    return sources, edges, gaps
