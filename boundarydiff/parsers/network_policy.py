import warnings
from dataclasses import dataclass
from ipaddress import collapse_addresses, ip_network

from boundarydiff.model.boundary import (
    BoundaryGraph,
    Edge,
    EdgeType,
    Evidence,
    Exposure,
    ExposureState,
    NetworkRule,
    Node,
    NodeType,
)
from boundarydiff.model.coverage import CoverageGap, ScanCoverage

PRIVATE_RANGES = tuple(
    ip_network(cidr)
    for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
NAMESPACE_NAME_LABEL = "kubernetes.io/metadata.name"


@dataclass(frozen=True)
class Workload:
    id: str
    namespace: str
    labels: dict[str, str]
    complete_labels: bool


def _matches(labels: dict[str, str], selector: dict, complete: bool) -> bool | None:
    unknown = False
    for key, value in selector.get("matchLabels", {}).items():
        if key not in labels and not complete:
            unknown = True
        elif labels.get(key) != value:
            return False

    for expr in selector.get("matchExpressions", []):
        key = expr["key"]
        operator = expr["operator"]
        values = expr.get("values", [])
        if operator not in ("In", "NotIn", "Exists", "DoesNotExist"):
            raise ValueError("unsupported NetworkPolicy selector operator")
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise ValueError("invalid NetworkPolicy selector values")
        if bool(values) != (operator in {"In", "NotIn"}):
            raise ValueError("invalid NetworkPolicy selector value count")
        if key not in labels and not complete:
            unknown = True
            continue

        present = key in labels
        value = labels.get(key)
        checks = {
            "In": present and value in values,
            "NotIn": not present or value not in values,
            "Exists": present,
            "DoesNotExist": not present,
        }
        if not checks[operator]:
            return False
    return None if unknown else True


def _workload_peers(
    peer: dict,
    namespace: str,
    workloads: list[Workload],
    namespace_labels: dict[str, dict[str, str]],
    diagnostics: set[str],
) -> list[str]:
    result = []
    for workload in workloads:
        remote_namespace = workload.namespace
        if "namespaceSelector" in peer:
            labels = {
                **namespace_labels.get(remote_namespace, {}),
                NAMESPACE_NAME_LABEL: remote_namespace,
            }
            namespace_match = _matches(
                labels, peer["namespaceSelector"], remote_namespace in namespace_labels
            )
        else:
            namespace_match = remote_namespace == namespace
        pod_match = _matches(
            workload.labels, peer.get("podSelector", {}), workload.complete_labels
        )
        if namespace_match is False or pod_match is False:
            continue
        if namespace_match is None or pod_match is None:
            diagnostics.add("peer selector has incomplete namespace or pod labels")
            continue
        result.append(workload.id)
    return result


def cidr_peer(block: dict) -> tuple[Node, str, Exposure] | None:
    network = ip_network(block["cidr"])
    excluded = [ip_network(cidr) for cidr in block.get("except", [])]
    if any(
        item.version != network.version
        or item == network
        or not item.subnet_of(network)
        for item in excluded
    ):
        raise ValueError("NetworkPolicy ipBlock except must be inside its CIDR")
    exclusions = list(collapse_addresses(excluded))
    if exclusions == [network]:
        return None
    scope = str(network)
    description = scope
    if exclusions:
        description += " except " + ", ".join(map(str, exclusions))
    if network.prefixlen == 0:
        state = ExposureState.PUBLIC
    elif any(
        network.version == pool.version and network.subnet_of(pool)
        for pool in PRIVATE_RANGES
    ):
        state = ExposureState.PRIVATE
    else:
        state = ExposureState.UNKNOWN
    return (
        Node(f"endpoint:cidr:{scope}", NodeType.ENDPOINT, scope),
        description,
        Exposure(state, f"NetworkPolicy ipBlock {description}"),
    )


def _policy_types(spec: dict) -> list[str]:
    policy_types = spec.get("policyTypes")
    if policy_types is None:
        policy_types = ["Ingress", "Egress"] if spec.get("egress") else ["Ingress"]
    return policy_types


def _targets(policy: dict, workloads: list[Workload]) -> tuple[list[str], set[str]]:
    """Workloads a policy selects, and those whose selection is undetermined."""
    selector = policy["doc"]["spec"]["podSelector"]
    selected = []
    undetermined = set()
    for workload in workloads:
        if workload.namespace != policy["namespace"]:
            continue
        match = _matches(workload.labels, selector, workload.complete_labels)
        if match is None:
            undetermined.add(workload.id)
        elif match:
            selected.append(workload.id)
    return selected, undetermined - set(selected)


def isolation_states(
    policies: list[dict], workloads: list[Workload]
) -> dict[str, dict[str, str]]:
    """Whether any NetworkPolicy isolates each workload, per direction.

    Kubernetes isolates a pod in a direction as soon as one policy of that
    type selects it, whatever the policy allows, and leaves it open to every
    peer otherwise. Removing the last selecting policy therefore widens access
    without adding a relationship, so the state itself has to be recorded.
    """
    states = {
        workload.id: {"ingress": "unrestricted", "egress": "unrestricted"}
        for workload in workloads
    }
    for policy in policies:
        selected, undetermined = _targets(policy, workloads)
        for policy_type in _policy_types(policy["doc"]["spec"]):
            direction = str(policy_type).lower()
            if direction not in ("ingress", "egress"):
                continue
            for workload_id in undetermined:
                if states[workload_id][direction] != "isolated":
                    states[workload_id][direction] = "unknown"
            for workload_id in selected:
                states[workload_id][direction] = "isolated"
    return states


def network_policy_graph(
    policy: dict,
    workloads: list[Workload],
    namespace_labels: dict[str, dict[str, str]],
) -> BoundaryGraph:
    spec = policy["doc"]["spec"]
    namespace = policy["namespace"]
    evidence = Evidence(file=policy["file"], resource_name=policy["name"])
    nodes: dict[str, Node] = {}
    edges = []
    diagnostics: set[str] = set()
    targets, undetermined = _targets(policy, workloads)
    if undetermined:
        diagnostics.add("target selector has incomplete pod labels")
    if not targets:
        diagnostics.add("target selector matched no modeled workloads")

    policy_types = _policy_types(spec)
    for direction, key in (("Ingress", "from"), ("Egress", "to")):
        if direction not in policy_types:
            continue
        for rule in spec.get(direction.lower(), []):
            ports = sorted(
                (
                    str(port.get("protocol", "TCP")),
                    str(port.get("port", "all")),
                    str(port.get("endPort", "")),
                )
                for port in rule.get("ports", [])
            )
            for peer in rule.get(key) or [{}]:
                exposure = None
                scope = "selected workload"
                if "ipBlock" in peer:
                    if len(peer) != 1:
                        raise ValueError(
                            "NetworkPolicy ipBlock cannot be combined with selectors"
                        )
                    result = cidr_peer(peer["ipBlock"])
                    if result is None:
                        continue
                    node, scope, exposure = result
                    nodes[node.id] = node
                    peers = [node.id]
                elif peer:
                    exposure = Exposure(
                        ExposureState.PRIVATE, "NetworkPolicy selects cluster workloads"
                    )
                    if set(peer) - {"namespaceSelector", "podSelector"}:
                        raise ValueError("unknown NetworkPolicy peer selector")
                    peers = _workload_peers(
                        peer, namespace, workloads, namespace_labels, diagnostics
                    )
                else:
                    scope = "unrestricted peer"
                    node = Node("endpoint:network:any", NodeType.ENDPOINT, scope)
                    nodes[node.id] = node
                    peers = [node.id]
                    exposure = Exposure(
                        ExposureState.UNKNOWN, "NetworkPolicy unrestricted peer"
                    )
                for target in targets:
                    for peer_id in peers:
                        source, destination = (
                            (peer_id, target)
                            if direction == "Ingress"
                            else (target, peer_id)
                        )
                        edges.append(
                            Edge(
                                source,
                                destination,
                                EdgeType.CROSSES_BOUNDARY,
                                [evidence],
                                reason=f"NetworkPolicy {direction.lower()} on {ports or 'all ports'} with peer {scope}",
                                exposure=(
                                    exposure
                                    if direction == "Ingress"
                                    else Exposure(
                                        ExposureState.PRIVATE,
                                        "NetworkPolicy egress originates from selected workloads",
                                    )
                                ),
                                network_rule=(
                                    NetworkRule.INGRESS
                                    if direction == "Ingress"
                                    else NetworkRule.EGRESS
                                ),
                            )
                        )

    for diagnostic in sorted(diagnostics):
        warnings.warn(
            f"{policy['file']}: NetworkPolicy {policy['name']}: {diagnostic}",
            stacklevel=2,
        )
    return BoundaryGraph(
        list(nodes.values()),
        edges,
        coverage=ScanCoverage.collect(
            (policy["file"],),
            (
                CoverageGap(
                    "k8s.network_policy_unresolved",
                    policy["file"],
                    policy["name"],
                    diagnostic,
                )
                for diagnostic in diagnostics
            ),
        ),
    )
