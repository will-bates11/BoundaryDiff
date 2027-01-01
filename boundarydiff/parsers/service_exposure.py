"""Exposure of a Kubernetes Service outside its cluster."""

from typing import Any, Iterable

from boundarydiff.model.boundary import (
    Edge,
    EdgeType,
    Evidence,
    Exposure,
    ExposureState,
    Traffic,
)
from boundarydiff.model.coverage import CoverageGap
from boundarydiff.parsers.network_policy import cidr_peer
from boundarydiff.parsers.source_ranges import ANNOTATION, annotated

AWS = "service.beta.kubernetes.io/aws-load-balancer-"
# Provider -> annotation -> the values that declare an internal and an
# external balancer. A provider reads its own annotations and no others.
SCHEME_ANNOTATIONS = {
    "aws": {
        AWS + "scheme": ({"internal"}, {"internet-facing"}),
        AWS + "internal": ({"true"}, {"false"}),
    },
    "azure": {
        "service.beta.kubernetes.io/azure-load-balancer-internal": (
            {"true"},
            {"false"},
        ),
    },
    "gke": {
        "networking.gke.io/load-balancer-type": ({"internal"}, {"external"}),
        "cloud.google.com/load-balancer-type": ({"internal"}, {"external"}),
    },
}
PROVIDERS = tuple(SCHEME_ANNOTATIONS)
# The ranges of a balancer that names none.
EVERYWHERE = ("0.0.0.0/0", "::/0")
PUBLIC = ("endpoint:public", "public")
# The network around the cluster, which reaches an internal load balancer.
PRIVATE = ("endpoint:private", "private")


def _declared(annotations: dict, providers: Iterable[str]) -> set[str]:
    """The schemes that the annotations of these providers declare."""
    declared = set()
    for provider in providers:
        for annotation, (internal, external) in SCHEME_ANNOTATIONS[provider].items():
            if annotation not in annotations:
                continue
            value = str(annotations[annotation]).strip().lower()
            declared.add(
                "internal"
                if value in internal
                else "internet-facing" if value in external else "unknown"
            )
    return declared


def _load_balancer_scheme(spec: dict, annotations: dict, provider: str | None) -> str:
    """internal, internet-facing, unknown, or unread.

    Without a provider, an annotation of any provider is taken at its word.
    With one, an internal annotation of another provider is unread: the
    cluster ignores it and creates the balancer that its default calls for,
    which is not what the manifest asks for.
    """
    declared = _declared(annotations, [provider] if provider else PROVIDERS)
    if len(declared) == 1:
        return declared.pop()
    if declared:
        # Contradictory declarations do not establish a scheme.
        return "unknown"
    # Nothing that the cluster reads declares a scheme, so a declaration that
    # is left belongs to another provider.
    if "internal" in _declared(annotations, PROVIDERS):
        return "unread"
    # A dedicated controller chooses its own default, which for the AWS Load
    # Balancer Controller is internal. Without one, cloud providers create an
    # external balancer.
    aws_controller = provider in (None, "aws") and str(
        annotations.get(AWS + "type", "")
    ).lower() in ("external", "nlb-ip")
    if spec.get("loadBalancerClass") or aws_controller:
        return "unknown"
    return "internet-facing"


def _opens(ports: Any) -> tuple[str, ...]:
    """The ports of a Service, or nothing where one of them is no number."""
    found = set()
    for port in ports or []:
        number, protocol = port.get("port"), port.get("protocol", "TCP")
        if type(number) is not int or not isinstance(protocol, str):
            return ()
        found.add(f"{protocol} {number}")
    return tuple(sorted(found))


def service_exposure(
    doc: dict[str, Any],
    namespace: str,
    name: str,
    file_path: str,
    provider: str | None = None,
) -> tuple[list[tuple[str, str]], list[Edge], list[CoverageGap]]:
    """Relationships that reach a Service from outside the cluster.

    Returns the source endpoints as (node ID, name), the relationships, and
    coverage gaps. Exposure that the manifest does not establish is reported
    as unknown instead of being assumed private, so a policy can refuse it.
    provider is the cloud provider of the cluster, if it is known.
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
    opens = _opens(spec.get("ports"))
    sources: list[tuple[str, str]] = []
    edges: list[Edge] = []
    gaps: list[CoverageGap] = []

    def expose(
        source: tuple[str, str],
        exposure: Exposure,
        description: str,
        ranges: tuple[str, ...] = (),
    ) -> None:
        sources.append(source)
        edges.append(
            Edge(
                from_node=source[0],
                to_node=target,
                type=EdgeType.CALLS,
                evidence=[Evidence(file=file_path, resource_name=name)],
                reason=f"{description} exposes ports {ports or 'none declared'}",
                exposure=exposure,
                traffic=Traffic(opens, ranges) if opens else None,
            )
        )

    def unknown(description: str, basis: str) -> None:
        gaps.append(CoverageGap("k8s.service_exposure_unknown", file_path, name, basis))
        expose(PUBLIC, Exposure(ExposureState.UNKNOWN, basis), description)

    service_type = spec.get("type") or "ClusterIP"
    if service_type == "LoadBalancer":
        description = "Service type LoadBalancer"
        scheme = _load_balancer_scheme(spec, annotations, provider)
        internal = scheme == "internal"
        ranges = spec.get("loadBalancerSourceRanges") or []
        declared = "loadBalancerSourceRanges"
        # The annotation is the older form, and the field outweighs it.
        listed = None if ranges else annotated(annotations, ANNOTATION)
        if listed is not None:
            declared = ANNOTATION.rpartition("/")[2]
            ranges = listed.blocks
        if scheme == "unread":
            unknown(
                description,
                "Service declares an internal load balancer with an annotation "
                f"that provider {provider} does not read",
            )
        elif scheme == "unknown":
            unknown(description, "Service load balancer scheme is not established")
        elif ranges is None:
            unknown(description, "Service source ranges cannot be read")
        elif ranges:
            # An internal balancer has no public address. A range admits only
            # what reaches it through the network around the cluster, and a
            # range of every address admits that whole network.
            everywhere: list[str] = []
            for cidr in ranges:
                if not isinstance(cidr, str):
                    raise ValueError("Service loadBalancerSourceRanges must be CIDRs")
                peer = cidr_peer({"cidr": cidr})
                if peer is None:
                    continue
                node, scope, exposure = peer
                basis = f"Service {declared} {scope}"
                if not internal:
                    expose(
                        (node.id, node.name),
                        Exposure(exposure.state, basis),
                        description,
                        (scope,),
                    )
                elif exposure.state == ExposureState.PUBLIC:
                    everywhere.append(scope)
                else:
                    expose(
                        (node.id, node.name),
                        Exposure(
                            ExposureState.PRIVATE, f"{basis} with an internal scheme"
                        ),
                        description,
                        (scope,),
                    )
            if everywhere:
                expose(
                    PRIVATE,
                    Exposure(
                        ExposureState.PRIVATE,
                        f"Service {declared} {', '.join(everywhere)} "
                        "with an internal scheme",
                    ),
                    description,
                    tuple(everywhere),
                )
        elif internal:
            expose(
                PRIVATE,
                Exposure(
                    ExposureState.PRIVATE,
                    "Service type LoadBalancer with an internal scheme",
                ),
                description,
                EVERYWHERE,
            )
        else:
            expose(
                PUBLIC,
                Exposure(
                    ExposureState.PUBLIC,
                    "Service type LoadBalancer without an internal scheme",
                ),
                description,
                EVERYWHERE,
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
