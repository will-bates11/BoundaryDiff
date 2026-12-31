import json
import warnings
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import collapse_addresses, ip_network
from typing import Any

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
from boundarydiff.model.text import terminal_text

PRIVATE_RANGES = tuple(
    ip_network(cidr)
    for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
NAMESPACE_NAME_LABEL = "kubernetes.io/metadata.name"
NAMESPACE_PEER_PREFIX = "endpoint:namespace:"
PODS_PEER_PREFIX = "endpoint:pods:"
# Whether the operator of a selector expression takes values.
OPERATORS = {"In": True, "NotIn": True, "Exists": False, "DoesNotExist": False}
# The longest record of what the policies of one direction select, as compact
# JSON. A longer one is written as its digest.
MAX_RECORD_LENGTH = 16384
# The selectors of a peer: one for its namespaces and one for their pods.
Selectors = tuple[dict, dict]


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


def selects(
    selectors: Selectors,
    workload: Workload,
    namespace_labels: dict[str, dict[str, str]],
) -> bool | None:
    """Whether the selectors select the pods of a workload. None when the
    manifests do not show the labels that decide it."""
    namespaces, pods = selectors
    if not isinstance(workload.labels, dict):
        return None
    of_namespace = {
        **namespace_labels.get(workload.namespace, {}),
        NAMESPACE_NAME_LABEL: workload.namespace,
    }
    in_namespace = _matches(
        of_namespace, namespaces, workload.namespace in namespace_labels
    )
    if in_namespace is False:
        return False
    selected = _matches(workload.labels, pods, workload.complete_labels)
    if selected is False:
        return False
    return None if in_namespace is None or selected is None else True


def _requirements(selector: Any) -> list[tuple[str, str, tuple[str, ...]]]:
    """What a selector asks for, each requirement once and in one order.

    Matching stops at the first requirement that fails, so it may never read
    one that the API would not accept. A node cannot stand for such a
    selector, and it is refused here.
    """
    labels = selector.get("matchLabels", {})
    if not isinstance(labels, dict) or not all(
        isinstance(part, str) for label in labels.items() for part in label
    ):
        raise ValueError("invalid NetworkPolicy selector labels")
    found = {(key, "In", (value,)) for key, value in labels.items()}
    for expression in selector.get("matchExpressions", []):
        key = expression["key"]
        operator = expression["operator"]
        values = expression.get("values", [])
        if not isinstance(key, str):
            raise ValueError("invalid NetworkPolicy selector key")
        if operator not in OPERATORS:
            raise ValueError("unsupported NetworkPolicy selector operator")
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise ValueError("invalid NetworkPolicy selector values")
        if bool(values) != OPERATORS[operator]:
            raise ValueError("invalid NetworkPolicy selector value count")
        found.add((key, operator, tuple(sorted(set(values)))))
    return sorted(found)


def selector_text(selector: Any) -> str:
    """A selector in the form that kubectl takes, the same for every way of
    writing it. Empty for the selector of everything."""
    parts = []
    for key, operator, values in _requirements(selector):
        if operator == "In" and len(values) == 1:
            parts.append(f"{key}={values[0]}")
        elif operator == "In":
            parts.append(f"{key} in ({','.join(values)})")
        elif operator == "NotIn":
            parts.append(f"{key} notin ({','.join(values)})")
        else:
            parts.append(key if operator == "Exists" else f"!{key}")
    return ",".join(sorted(parts))


def _implied_labels(selector: Any) -> dict[str, str]:
    """The labels that everything a selector selects carries."""
    return {
        key: values[0]
        for key, operator, values in _requirements(selector)
        if operator == "In" and len(values) == 1
    }


def _named_namespaces(selector: Any) -> list[str] | None:
    """The namespaces that a selector names, where it asks for nothing but
    their names. None for any other selector."""
    requirements = _requirements(selector)
    if not requirements or any(
        key != NAMESPACE_NAME_LABEL or operator != "In"
        for key, operator, _ in requirements
    ):
        return None
    names = set(requirements[0][2])
    for _, _, values in requirements[1:]:
        names &= set(values)
    return sorted(names)


@dataclass(frozen=True)
class OutsidePeer:
    """Pods that a peer of a policy names and the scan holds no workload of.

    The labels are what is known of every one of these pods and of their
    namespaces. They decide whether another selector takes all of them.
    """

    id: str
    name: str
    namespaces: str
    pods: str
    namespace_labels: dict[str, str]
    complete_namespace: bool
    pod_labels: dict[str, str]

    def node(self) -> Node:
        return Node(self.id, NodeType.ENDPOINT, self.name)


class OutsidePeers:
    """The peers of the policies of a scan that select none of its workloads.

    A peer that names its namespaces is read namespace by namespace, so that
    naming one more shows although another holds a workload of the scan. A
    workload that the peer may select counts as held: the peer is then a
    coverage gap and no node.
    """

    def __init__(
        self, workloads: list[Workload], namespace_labels: dict[str, dict[str, str]]
    ) -> None:
        self.workloads = workloads
        self.namespace_labels = namespace_labels
        self.known: dict[str, OutsidePeer] = {}

    def of(self, namespaces: Any, pods: Any) -> list[OutsidePeer]:
        names = _named_namespaces(namespaces)
        pod_text = selector_text(pods)
        pod_labels = _implied_labels(pods)
        held = {
            workload.namespace
            for workload in self.workloads
            if selects((namespaces, pods), workload, self.namespace_labels) is not False
        }
        if names is None:
            if held:
                return []
            text = selector_text(namespaces)
            scope = f"{text}:{pod_text}"
            found = [
                OutsidePeer(
                    PODS_PEER_PREFIX + scope,
                    f"pods {scope}",
                    text,
                    pod_text,
                    _implied_labels(namespaces),
                    False,
                    pod_labels,
                )
            ]
        else:
            found = []
            for name in names:
                if name in held:
                    continue
                text = f"{NAMESPACE_NAME_LABEL}={name}"
                scope = f"{text}:{pod_text}"
                found.append(
                    OutsidePeer(
                        (
                            PODS_PEER_PREFIX + scope
                            if pod_text
                            else NAMESPACE_PEER_PREFIX + name
                        ),
                        f"pods {scope}" if pod_text else f"namespace {name}",
                        text,
                        pod_text,
                        {
                            **self.namespace_labels.get(name, {}),
                            NAMESPACE_NAME_LABEL: name,
                        },
                        name in self.namespace_labels,
                        pod_labels,
                    )
                )
        for peer in found:
            self.known.setdefault(peer.id, peer)
        return found


def peer_records(namespaces: Any, pods: Any) -> list[dict]:
    """The selectors of a peer in the form of a workload record, the same for
    every way of writing them. A peer that names its namespaces is one record
    for each, as it is one node for each."""

    def written(selector: Any) -> list:
        return [
            [key, operator, list(values)]
            for key, operator, values in _requirements(selector)
        ]

    names = _named_namespaces(namespaces)
    scopes = (
        [written(namespaces)]
        if names is None
        else [[[NAMESPACE_NAME_LABEL, "In", [name]]] for name in names]
    )
    return [{"namespaces": scope, "pods": written(pods)} for scope in scopes]


def admitted_records(
    namespaces: Any, pods: Any, ports: list[str], outside: OutsidePeers
) -> list[dict]:
    """A peer that a rule admits, for the record of a workload. in_scan says
    that the peer selects, or may select, a workload of the scan. It has no
    node of its own then."""
    records = []
    for record in peer_records(namespaces, pods):
        scope = {
            "matchExpressions": [
                {
                    "key": key,
                    "operator": operator,
                    **({"values": values} if values else {}),
                }
                for key, operator, values in record["namespaces"]
            ]
        }
        records.append(
            {**record, "ports": ports, "in_scan": not outside.of(scope, pods)}
        )
    return records


def bounded_record(entries: list[dict]) -> list[dict] | str:
    """The entries, or their digest where they are too long to be written on
    every workload that they apply to."""
    text = json.dumps(entries, separators=(",", ":"), sort_keys=True)
    if len(text) <= MAX_RECORD_LENGTH:
        return entries
    return "sha256:" + sha256(text.encode("utf-8")).hexdigest()


def sorted_records(entries: list[dict]) -> list[dict]:
    """Each entry once, in an order that the input does not decide."""
    by_text = {json.dumps(entry): entry for entry in entries}
    return [by_text[text] for text in sorted(by_text)]


def _covers(selector: dict, text: str, labels: dict[str, str], complete: bool) -> bool:
    return (
        selector_text(selector) == text or _matches(labels, selector, complete) is True
    )


def covers(selectors: Selectors, peer: OutsidePeer) -> bool:
    """Whether the selectors certainly select every pod of an outside peer.

    Nothing more is known of such pods than what their own selector says, so
    a selector that only may select them covers nothing.
    """
    namespaces, pods = selectors
    return _covers(
        namespaces, peer.namespaces, peer.namespace_labels, peer.complete_namespace
    ) and _covers(pods, peer.pods, peer.pod_labels, False)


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


def _port_text(port: dict) -> str:
    protocol = str(port.get("protocol", "TCP"))
    if port.get("port") is None:
        return protocol
    end = port.get("endPort")
    return f"{protocol} {port['port']}" + ("" if end is None else f"-{end}")


def policy_peers(
    policy: dict, workloads: list[Workload], outside: OutsidePeers
) -> dict[str, dict[str, list[dict]]]:
    """The selectors that a NetworkPolicy admits, for each workload that it
    selects, by direction. An address range is a node and has no record. The
    policy is one that network_policy_graph has read."""
    spec = policy["doc"]["spec"]
    of_direction: dict[str, list[dict]] = {}
    for direction, key in (("ingress", "from"), ("egress", "to")):
        if direction.capitalize() not in _policy_types(spec):
            continue
        records = of_direction[direction] = []
        for rule in spec.get(direction, []):
            ports = sorted({_port_text(port) for port in rule.get("ports", [])})
            for peer in rule.get(key) or [{}]:
                if "ipBlock" in peer:
                    continue
                if not peer:
                    records.append(
                        {"namespaces": [], "pods": [], "ports": ports, "in_scan": False}
                    )
                    continue
                named = {"matchLabels": {NAMESPACE_NAME_LABEL: policy["namespace"]}}
                records += admitted_records(
                    peer.get("namespaceSelector", named),
                    peer.get("podSelector", {}),
                    ports,
                    outside,
                )
    return {target: of_direction for target in _targets(policy, workloads)[0]}


def network_policy_graph(
    policy: dict,
    workloads: list[Workload],
    namespace_labels: dict[str, dict[str, str]],
    outside: OutsidePeers,
) -> BoundaryGraph:
    """What a NetworkPolicy admits. outside collects the peers that select
    no workload of the scan, for the policies that are read around this one.
    """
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
                elsewhere: list[OutsidePeer] = []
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
                    elsewhere = outside.of(
                        (
                            peer["namespaceSelector"]
                            if "namespaceSelector" in peer
                            else {"matchLabels": {NAMESPACE_NAME_LABEL: namespace}}
                        ),
                        peer.get("podSelector", {}),
                    )
                else:
                    scope = "unrestricted peer"
                    node = Node("endpoint:network:any", NodeType.ENDPOINT, scope)
                    nodes[node.id] = node
                    peers = [node.id]
                    exposure = Exposure(
                        ExposureState.UNKNOWN, "NetworkPolicy unrestricted peer"
                    )
                admitted = [(peer_id, scope, exposure) for peer_id in peers]
                for pods in elsewhere:
                    # Kept by the scan only with a relationship, which a
                    # policy without a target does not give it.
                    nodes[pods.id] = pods.node()
                    admitted.append(
                        (
                            pods.id,
                            pods.name,
                            Exposure(
                                ExposureState.PRIVATE,
                                "NetworkPolicy selects pods outside the scan",
                            ),
                        )
                    )
                for target in targets:
                    for peer_id, scope, exposure in admitted:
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
            terminal_text(
                f"{policy['file']}: NetworkPolicy {policy['name']}: {diagnostic}"
            ),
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
