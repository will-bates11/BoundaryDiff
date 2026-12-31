"""The cluster-wide policies of the Kubernetes network policy API.

The API group policy.networking.k8s.io (kubernetes-sigs/network-policy-api)
has had two shapes. AdminNetworkPolicy and BaselineAdminNetworkPolicy are
served in v1alpha1, with the peers of release 0.1.7. ClusterNetworkPolicy,
whose tier is Admin or Baseline, is served in v1alpha2 and v1beta1, which
have the same fields. Any other version, and any field that is not named
here, is not evaluated.

A connection is decided in three steps:

1. The admin tier. Policies are ordered by priority, lowest number first,
   and the rules of a policy as written. The first rule that names the peer
   decides: Allow (Accept in a ClusterNetworkPolicy) admits the traffic
   whatever a NetworkPolicy says, Deny drops it, and Pass hands it on.
2. NetworkPolicy, for traffic that the admin tier did not decide.
3. The baseline tier, only for a pod that no NetworkPolicy selects.

So an Allow rule of the admin tier is a relationship of its own, and a Deny
rule takes away the relationships that a NetworkPolicy declares for the same
peers. What is read is an upper bound of what is admitted:

- A rule that is limited to ports decides for those ports only. The ports
  are named in the reason and not compared, so such a rule neither hides a
  later rule nor takes a relationship away.
- A rule for address ranges decides for no workload, since the addresses of
  the pods are not in the manifests.
- The API leaves open which of two policies of one priority is applied
  first. Each is read as if it were, and a peer counts as denied only where
  every one of them that decides for it denies it.

The baseline tier adds no relationship. It applies only where no
NetworkPolicy selects the pod, and such a workload is recorded as
unrestricted, which is open to every peer. An Allow there adds nothing to
that, and a Deny is not recorded as isolation: it stops applying once a
NetworkPolicy selects the pod, and the peers of an ingress rule are pods, so
it drops no traffic from outside the pod network.

What a Deny of either tier covers is recorded on the workload instead, as a
state per direction, so that a change which removes the default deny of a
cluster shows in a diff. The state is a lower bound of what is denied:

- all_pods: a Deny for every pod on all ports is read before any rule that
  may admit a pod. A Pass of the admin tier leads to the baseline tier, so
  what it takes is denied where that tier denies every pod as well.
- some: a Deny applies that covers less, or that comes after such a rule.
- unknown: a Deny may apply. The policy may select the pods, or a
  NetworkPolicy may, which would end the baseline tier for them.

The rules behind the state some are recorded too, with the selectors of
their peers, so that a Deny that is narrowed without leaving that state shows
in a diff.

A peer of an Allow rule that selects no workload of the scan is a node that
stands for its pods, as it is for a NetworkPolicy. An earlier rule decides
for such pods only where it certainly takes all of them, so a rule that may
take them leaves the relationship standing.

Pods on the host network are neither subjects nor peers of these policies.
"""

import json
import warnings
from collections import Counter
from dataclasses import dataclass, field
from hashlib import sha256
from ipaddress import ip_network
from itertools import groupby
from typing import Any, Iterable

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
from boundarydiff.model.text import terminal_text
from boundarydiff.parsers import limits
from boundarydiff.parsers.network_policy import (
    OutsidePeers,
    Workload,
    admitted_records,
    bounded_record,
    cidr_peer,
    covers,
    may_cover,
    peer_records,
    selects,
    sorted_records,
)

GROUP = "policy.networking.k8s.io"
ADMIN_POLICY = "AdminNetworkPolicy"
BASELINE_POLICY = "BaselineAdminNetworkPolicy"
CLUSTER_POLICY = "ClusterNetworkPolicy"
# The versions of each kind that are evaluated.
VERSIONS: dict[str, frozenset[str]] = {
    ADMIN_POLICY: frozenset({"v1alpha1"}),
    BASELINE_POLICY: frozenset({"v1alpha1"}),
    CLUSTER_POLICY: frozenset({"v1alpha2", "v1beta1"}),
}
ADMIN = "Admin"
BASELINE = "Baseline"
ALLOW = "allow"
DENY = "deny"
PASS = "pass"
ACTIONS: dict[str, dict[str, str]] = {
    ADMIN_POLICY: {"Allow": ALLOW, "Deny": DENY, "Pass": PASS},
    # A baseline policy of v1alpha1 has nothing after it to pass to.
    BASELINE_POLICY: {"Allow": ALLOW, "Deny": DENY},
    CLUSTER_POLICY: {"Accept": ALLOW, "Deny": DENY, "Pass": PASS},
}
PROTOCOLS = ("TCP", "UDP", "SCTP")
OPERATORS = {"In": True, "NotIn": True, "Exists": False, "DoesNotExist": False}
MAX_PRIORITY = 1000
# What a Deny covers on a workload, from most to least.
ALL_PODS = "all_pods"
SOME = "some"
NOT_DENIED = "none"
NOT_KNOWN = "unknown"
MAX_PORT = 65535
UNRESOLVED = "k8s.network_policy_unresolved"
INCOMPLETE_SUBJECT = "subject selector has incomplete namespace or pod labels"
NO_SUBJECT = "subject selector matched no modeled workloads"
INCOMPLETE_PEER = "peer selector has incomplete namespace or pod labels"

# A policy that selects no workload of the scan, by its kind and its name.
POLICY_PREFIX = "boundary:cluster_network_policy:"
# The peers of the Pass rules before an Allow that are written with it. More
# are written as their digest, so that a record grows with the rules alone.
MAX_PASSES = 50

# The pods of the namespaces that the first selector selects, that the
# second selects.
Pods = tuple[dict, dict]


# A peer that is every pod: any namespace, and any pod in it.
EVERY_POD: Pods = (
    {"matchLabels": {}, "matchExpressions": []},
    {"matchLabels": {}, "matchExpressions": []},
)


class NotEvaluated(ValueError):
    """A part of a policy that the scan does not read."""


@dataclass(frozen=True)
class Rule:
    action: str
    pods: tuple[Pods, ...]
    networks: tuple[str, ...]
    # No ports: the rule is for all traffic of its peers.
    ports: tuple[str, ...]


@dataclass(frozen=True)
class ClusterPolicy:
    kind: str
    name: str
    file: str
    tier: str
    priority: int
    subject: Pods
    ingress: tuple[Rule, ...]
    egress: tuple[Rule, ...]


@dataclass
class Evaluation:
    """What the cluster-wide policies of a scan add to its graph.

    denied holds the relationships, as (from, to, direction), that a rule of
    the admin tier drops before any NetworkPolicy is asked.
    """

    evaluated: bool = True
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    gaps: list[CoverageGap] = field(default_factory=list)
    denied: set[tuple[str, str, NetworkRule]] = field(default_factory=set)
    # Workload -> what a Deny of either tier covers in each direction, for
    # the workloads where one applies or may apply.
    denies: dict[str, dict[str, str]] = field(default_factory=dict)
    # Workload -> the rules in and around a Deny that covers some pods.
    rules: dict[str, dict[str, list[dict] | str]] = field(default_factory=dict)
    # Workload -> the peers that an Allow of the admin tier admits.
    admitted: dict[str, dict[str, list[dict]]] = field(default_factory=dict)


def _fields(value: Any, allowed: Iterable[str], what: str) -> dict:
    """A mapping with no field but these."""
    if not isinstance(value, dict):
        raise NotEvaluated(f"{what} is not a mapping")
    for key in value:
        if key not in allowed:
            raise NotEvaluated(f"{what} has the field {key}")
    return value


def _one_field(value: Any, what: str) -> tuple[str, Any]:
    """The one field of a mapping that the API takes with exactly one."""
    if not isinstance(value, dict) or len(value) != 1:
        raise NotEvaluated(f"{what} does not set exactly one field")
    ((key, held),) = value.items()
    return key, held


def _selector(value: Any, what: str) -> dict:
    """A label selector, checked so that matching it cannot fail."""
    selector = _fields(value, ("matchLabels", "matchExpressions"), what)
    labels = selector.get("matchLabels")
    labels = {} if labels is None else labels
    if not isinstance(labels, dict) or not all(
        isinstance(part, str) for label in labels.items() for part in label
    ):
        raise NotEvaluated(f"{what} has labels that are not text")
    expressions = selector.get("matchExpressions")
    expressions = [] if expressions is None else expressions
    if not isinstance(expressions, list):
        raise NotEvaluated(f"{what} has expressions that are not a list")
    read = []
    for expression in expressions:
        _fields(expression, ("key", "operator", "values"), f"an expression of {what}")
        key = expression.get("key")
        operator = expression.get("operator")
        values = expression.get("values")
        values = [] if values is None else values
        if (
            not isinstance(key, str)
            or not isinstance(operator, str)
            or operator not in OPERATORS
            or not isinstance(values, list)
            or not all(isinstance(held, str) for held in values)
            or bool(values) != OPERATORS[operator]
        ):
            raise NotEvaluated(f"{what} has an expression that is not read")
        read.append({"key": key, "operator": operator, "values": values})
    return {"matchLabels": labels, "matchExpressions": read}


def _pods(key: str, value: Any, kind: str, what: str) -> Pods:
    """The pods that a namespaces or a pods field selects."""
    if key == "namespaces":
        return _selector(value, f"{what} namespaces"), _selector({}, what)
    held = _fields(value, ("namespaceSelector", "podSelector"), f"{what} pods")
    if "podSelector" not in held:
        raise NotEvaluated(f"{what} pods has no podSelector")
    if "namespaceSelector" in held or kind != CLUSTER_POLICY:
        # Only a ClusterNetworkPolicy may leave it out, for every namespace.
        namespaces = _selector(held.get("namespaceSelector"), f"{what} pods")
    else:
        namespaces = _selector({}, what)
    return namespaces, _selector(held["podSelector"], f"{what} pods")


def _port(value: Any, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise NotEvaluated(f"{what} has a port that is not a number")
    if not 1 <= value <= MAX_PORT:
        raise NotEvaluated(f"{what} has a port outside 1 to {MAX_PORT}")
    return value


def _range(value: Any, what: str, allowed: tuple[str, ...]) -> str:
    held = _fields(value, allowed, f"a port range of {what}")
    start = _port(held.get("start"), what)
    end = _port(held.get("end"), what)
    if start >= end:
        raise NotEvaluated(f"{what} has a port range that does not go up")
    return f"{start}-{end}"


def _protocol(held: dict, what: str) -> str:
    protocol = held.get("protocol", "TCP")
    if protocol not in PROTOCOLS:
        raise NotEvaluated(f"{what} has a protocol that is not read")
    return protocol


def _named(value: Any, what: str) -> str:
    if not isinstance(value, str) or not value:
        raise NotEvaluated(f"{what} has a port name that is not text")
    return f"named {value}"


def _ports(value: Any, what: str) -> tuple[str, ...]:
    """The ports of a rule of v1alpha1, as text."""
    if not isinstance(value, list) or not value:
        raise NotEvaluated(f"{what} has ports that are not a list of ports")
    read = set()
    for item in value:
        key, held = _one_field(item, f"a port of {what}")
        if key == "portNumber":
            _fields(held, ("protocol", "port"), f"a port of {what}")
            read.add(f"{_protocol(held, what)} {_port(held.get('port'), what)}")
        elif key == "portRange":
            ports = _range(held, what, ("protocol", "start", "end"))
            read.add(f"{_protocol(held, what)} {ports}")
        elif key == "namedPort":
            read.add(_named(held, what))
        else:
            raise NotEvaluated(f"{what} has a port with {key}")
    return tuple(sorted(read))


def _protocols(value: Any, what: str) -> tuple[str, ...]:
    """The protocols of a rule of a ClusterNetworkPolicy, as text."""
    if not isinstance(value, list) or not value:
        raise NotEvaluated(f"{what} has protocols that are not a list of them")
    read = set()
    for item in value:
        key, held = _one_field(item, f"a protocol of {what}")
        if key == "destinationNamedPort":
            read.add(_named(held, what))
        elif isinstance(key, str) and key.upper() in PROTOCOLS and key.islower():
            _fields(held, ("destinationPort",), f"a protocol of {what}")
            port, number = _one_field(
                held.get("destinationPort"), f"a destination port of {what}"
            )
            if port == "number":
                read.add(f"{key.upper()} {_port(number, what)}")
            elif port == "range":
                read.add(f"{key.upper()} {_range(number, what, ('start', 'end'))}")
            else:
                raise NotEvaluated(f"{what} has a destination port with {port}")
        else:
            raise NotEvaluated(f"{what} has a protocol with {key}")
    return tuple(sorted(read))


def _networks(value: Any, what: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise NotEvaluated(f"{what} has networks that are not a list of ranges")
    read = []
    for item in value:
        try:
            if not isinstance(item, str) or "/" not in item:
                raise ValueError
            read.append(str(ip_network(item)))
        except ValueError:
            raise NotEvaluated(f"{what} has a network that is no range") from None
    return tuple(read)


def _rule(value: Any, kind: str, direction: NetworkRule, what: str) -> Rule:
    peers_key = "from" if direction is NetworkRule.INGRESS else "to"
    ports_key = "protocols" if kind == CLUSTER_POLICY else "ports"
    held = _fields(value, ("name", "action", peers_key, ports_key), what)
    if not isinstance(held.get("name", ""), str):
        raise NotEvaluated(f"{what} has a name that is not text")
    action = held.get("action")
    if not isinstance(action, str) or action not in ACTIONS[kind]:
        raise NotEvaluated(f"{what} has an action that is not read")
    peers = held.get(peers_key)
    if not isinstance(peers, list) or not peers:
        raise NotEvaluated(f"{what} has no list of peers")
    pods: list[Pods] = []
    networks: list[str] = []
    for peer in peers:
        key, selected = _one_field(peer, f"a peer of {what}")
        if key in ("namespaces", "pods"):
            pods.append(_pods(key, selected, kind, f"a peer of {what}"))
        elif key == "networks" and direction is NetworkRule.EGRESS:
            networks.extend(_networks(selected, what))
        else:
            # Nodes and domain names, which the manifests do not resolve,
            # and any peer of a later version.
            raise NotEvaluated(f"{what} has a peer with {key}")
    ports: tuple[str, ...] = ()
    if ports_key in held:
        read = _protocols if kind == CLUSTER_POLICY else _ports
        ports = read(held[ports_key], what)
    return Rule(ACTIONS[kind][action], tuple(pods), tuple(networks), ports)


def _rules(value: Any, kind: str, direction: NetworkRule) -> tuple[Rule, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise NotEvaluated(f"{direction.value} is not a list of rules")
    return tuple(
        _rule(rule, kind, direction, f"{direction.value} rule {number}")
        for number, rule in enumerate(value, 1)
    )


def _priority(spec: dict) -> int:
    priority = spec.get("priority")
    if (
        isinstance(priority, bool)
        or not isinstance(priority, int)
        or not 0 <= priority <= MAX_PRIORITY
    ):
        raise NotEvaluated(f"the priority is not a number from 0 to {MAX_PRIORITY}")
    return priority


def read_policy(resource: dict) -> ClusterPolicy:
    """A policy of a version that is evaluated, or NotEvaluated with the
    part that is not read."""
    kind = resource["kind"]
    name = resource["name"]
    allowed = ["subject", "ingress", "egress"]
    if kind != BASELINE_POLICY:
        allowed.append("priority")
    if kind == CLUSTER_POLICY:
        allowed.append("tier")
    spec = _fields(resource["doc"].get("spec"), allowed, "the spec")
    tier = ADMIN
    priority = 0
    if kind == BASELINE_POLICY:
        tier = BASELINE
        if name != "default":
            # The API server takes no other, so nothing applies this one.
            raise NotEvaluated("a baseline policy has to be named default")
    else:
        priority = _priority(spec)
    if kind == CLUSTER_POLICY:
        tier = spec.get("tier")
        if tier not in (ADMIN, BASELINE):
            raise NotEvaluated("the tier is not Admin or Baseline")
    key, selected = _one_field(spec.get("subject"), "the subject")
    if key not in ("namespaces", "pods"):
        raise NotEvaluated(f"the subject has the field {key}")
    return ClusterPolicy(
        kind,
        name,
        resource["file"],
        tier,
        priority,
        _pods(key, selected, kind, "the subject"),
        _rules(spec.get("ingress"), kind, NetworkRule.INGRESS),
        _rules(spec.get("egress"), kind, NetworkRule.EGRESS),
    )


def _not_evaluated(resource: dict, reason: str) -> CoverageGap:
    return CoverageGap(
        UNRESOLVED,
        resource["file"],
        resource["name"],
        f"{resource['kind']} is not evaluated: {reason}",
    )


def _read(resources: list[dict]) -> tuple[list[ClusterPolicy], list[CoverageGap]]:
    """The policies, and a gap for each resource that keeps them from being
    evaluated."""
    policies = []
    gaps = []
    for resource in resources:
        try:
            policies.append(read_policy(resource))
        except NotEvaluated as error:
            gaps.append(_not_evaluated(resource, str(error)))
    declared = Counter((resource["kind"], resource["name"]) for resource in resources)
    latest = any(resource["kind"] == CLUSTER_POLICY for resource in resources)
    earlier = any(resource["kind"] != CLUSTER_POLICY for resource in resources)
    for resource in resources:
        if declared[(resource["kind"], resource["name"])] > 1:
            # Either can be the one that is applied.
            gaps.append(_not_evaluated(resource, "it is declared more than once"))
        if latest and earlier:
            # A cluster serves one shape of the API or the other.
            gaps.append(
                _not_evaluated(
                    resource,
                    "its order is not defined against the policies of the other "
                    "kinds in the scan",
                )
            )
    return policies, gaps


class _Walk:
    """The admin tier, for the pods of one workload in one direction."""

    def __init__(
        self,
        evaluation: "_Evaluator",
        subject: Workload,
        direction: NetworkRule,
    ) -> None:
        self.evaluation = evaluation
        self.subject = subject
        self.direction = direction

    def policy(
        self, policy: ClusterPolicy, closed: set[str], maybe: set[str]
    ) -> tuple[set[str], set[str], set[str], set[str], bool]:
        """Read the rules of a policy for peers that no earlier policy
        decided (closed) or may have decided (maybe). Returns the peers it
        decides, those it may decide, those it denies, those that a rule for
        some ports keeps a later Deny from taking away, and whether it
        admits or hands on an address range."""
        evaluation = self.evaluation
        ingress = self.direction is NetworkRule.INGRESS
        closed = set(closed)
        maybe = set(maybe)
        denied: set[str] = set()
        passed: set[str] = set()
        ranged = False
        rules = policy.ingress if ingress else policy.egress
        for rule in rules:
            named, unknown = evaluation.peers(rule)
            named -= closed
            unknown -= closed
            if unknown:
                evaluation.diagnose(policy, INCOMPLETE_PEER)
            if rule.action == ALLOW:
                for peer in sorted(named):
                    if peer in maybe:
                        # An earlier rule may have decided for this peer.
                        evaluation.diagnose(policy, INCOMPLETE_PEER)
                    else:
                        evaluation.admit(policy, rule, self.subject.id, peer, ingress)
                for network in rule.networks:
                    evaluation.admit_network(policy, rule, self.subject.id, network)
            if rule.networks and rule.action != DENY:
                # The range may hold the address of any pod, which this
                # rule then decides for before a later Deny is read.
                ranged = True
            if rule.ports:
                # A later Deny does not take a relationship away where this
                # rule leaves it standing: a Pass leaves these ports to a
                # NetworkPolicy, and an Allow that only may name the peer
                # has no relationship of its own for them.
                if rule.action == PASS:
                    passed |= named | unknown
                    passed |= evaluation.in_part(rule) - closed
                elif rule.action == ALLOW:
                    passed |= unknown
                continue
            if rule.action == PASS:
                # It hands on some of these pods, and a NetworkPolicy may
                # admit them.
                passed |= evaluation.in_part(rule) - closed
            if rule.action == DENY and not ranged:
                # The caller leaves out the peers that a rule may have
                # decided for, or kept standing, before this one.
                denied |= named
            closed |= named
            maybe |= unknown
        return closed, maybe, denied, passed, ranged


class _Evaluator:
    def __init__(
        self,
        workloads: list[Workload],
        namespace_labels: dict[str, dict[str, str]],
        result: Evaluation,
        outside: OutsidePeers,
    ) -> None:
        self.workloads = workloads
        self.namespace_labels = namespace_labels
        self.result = result
        self.outside = outside
        # Rule -> the outside peers that its own selectors stand for.
        self.own: dict[int, set[str]] = {}
        self.diagnostics: dict[tuple[str, str, str], set[str]] = {}
        self.nodes: dict[str, Node] = {}
        self.admitted: set[tuple[str, str, str]] = set()
        self._peers: dict[int, tuple[set[str], set[str]]] = {}
        self._in_part: dict[int, set[str]] = {}

    def diagnose(self, policy: ClusterPolicy, diagnostic: str) -> None:
        key = (policy.file, policy.kind, policy.name)
        self.diagnostics.setdefault(key, set()).add(diagnostic)

    def selected(self, pods: Pods) -> tuple[set[str], set[str]]:
        """The workloads that the selectors select, and those they may."""
        named = set()
        unknown = set()
        for workload in self.workloads:
            match = selects(pods, workload, self.namespace_labels)
            if match:
                named.add(workload.id)
            elif match is None:
                unknown.add(workload.id)
        return named, unknown

    def declare(self, policies: list[ClusterPolicy]) -> None:
        """Find the outside peers of the rules that admit, before any rule is
        read: an earlier rule decides for them only if it knows of them."""
        for policy in policies:
            for rule in policy.ingress + policy.egress:
                if rule.action == ALLOW:
                    self.own[id(rule)] = {
                        peer.id for pods in rule.pods for peer in self.outside.of(*pods)
                    }

    def peers(self, rule: Rule) -> tuple[set[str], set[str]]:
        """The peers that a rule decides for, and those it may decide for.
        Of the pods outside the scan it decides for those that it certainly
        takes all of."""
        if id(rule) not in self._peers:
            named: set[str] = set()
            unknown: set[str] = set()
            for pods in rule.pods:
                of_peer = self.selected(pods)
                named |= of_peer[0]
                unknown |= of_peer[1]
                named |= {
                    peer.id
                    for peer in self.outside.known.values()
                    if covers(pods, peer)
                }
            self._peers[id(rule)] = (named, unknown - named)
        named, unknown = self._peers[id(rule)]
        return set(named), set(unknown)

    def in_part(self, rule: Rule) -> set[str]:
        """The peers outside the scan that a rule may take pods of."""
        if id(rule) not in self._in_part:
            self._in_part[id(rule)] = {
                peer.id
                for peer in self.outside.known.values()
                if any(may_cover(pods, peer) for pods in rule.pods)
            }
        return self._in_part[id(rule)]

    def _admit(
        self,
        policy: ClusterPolicy,
        rule: Rule,
        subject: str,
        peer: str,
        scope: str,
        ingress: bool,
        selected: str = "cluster workloads",
    ) -> None:
        direction = "ingress" if ingress else "egress"
        reason = (
            f"{policy.kind} {direction} on {', '.join(rule.ports) or 'all ports'} "
            f"with peer {scope}"
        )
        source, destination = (peer, subject) if ingress else (subject, peer)
        if (source, destination, reason) in self.admitted:
            return
        self.admitted.add((source, destination, reason))
        # Of all the policies together, which are evaluated as one.
        limits.check_policy(
            {"file": policy.file, "name": policy.name},
            policy.kind,
            len(self.admitted),
        )
        basis = (
            f"{policy.kind} selects {selected}"
            if ingress
            else f"{policy.kind} egress originates from selected workloads"
        )
        self.result.edges.append(
            Edge(
                source,
                destination,
                EdgeType.CROSSES_BOUNDARY,
                [Evidence(file=policy.file, resource_name=policy.name)],
                reason=reason,
                exposure=Exposure(ExposureState.PRIVATE, basis),
                network_rule=NetworkRule.INGRESS if ingress else NetworkRule.EGRESS,
            )
        )

    def admit(
        self, policy: ClusterPolicy, rule: Rule, subject: str, peer: str, ingress: bool
    ) -> None:
        outside = self.outside.known.get(peer)
        if outside is None:
            self._admit(policy, rule, subject, peer, "selected workload", ingress)
        elif peer in self.own.get(id(rule), ()):
            # A rule that takes these pods with a wider selector records the
            # workloads of the scan alone, as it does without them.
            self.nodes.setdefault(peer, outside.node())
            self._admit(
                policy,
                rule,
                subject,
                peer,
                outside.name,
                ingress,
                "pods outside the scan",
            )

    def admit_network(
        self, policy: ClusterPolicy, rule: Rule, subject: str, network: str
    ) -> None:
        peer = cidr_peer({"cidr": network})
        # Only the exclusions of an ipBlock can leave a range empty.
        assert peer is not None
        node, scope, _ = peer
        self.nodes.setdefault(node.id, node)
        self._admit(policy, rule, subject, node.id, scope, False)


def _admin_tier(
    policies: list[ClusterPolicy], evaluator: _Evaluator, result: Evaluation
) -> None:
    subjects = {}
    for policy in policies:
        named, unknown = evaluator.selected(policy.subject)
        if unknown:
            evaluator.diagnose(policy, INCOMPLETE_SUBJECT)
        subjects[id(policy)] = (named, unknown)
    priorities = sorted({policy.priority for policy in policies})
    for direction in (NetworkRule.INGRESS, NetworkRule.EGRESS):
        ingress = direction is NetworkRule.INGRESS
        for subject in evaluator.workloads:
            walk = _Walk(evaluator, subject, direction)
            closed: set[str] = set()
            maybe: set[str] = set()
            passed: set[str] = set()
            ranged = False
            for priority in priorities:
                tied = [
                    policy
                    for policy in policies
                    if policy.priority == priority
                    and (policy.ingress if ingress else policy.egress)
                ]
                if any(subject.id in subjects[id(policy)][1] for policy in tied):
                    # A policy that may select these pods may decide first,
                    # so nothing after it is established for them.
                    break
                read = [
                    walk.policy(policy, closed, maybe)
                    for policy in tied
                    if subject.id in subjects[id(policy)][0]
                ]
                decided = set().union(*(of_policy[0] for of_policy in read))
                maybe = maybe.union(*(of_policy[1] for of_policy in read))
                passed = passed.union(*(of_policy[3] for of_policy in read))
                for peer in decided - closed - maybe - passed:
                    # Whichever of the policies is applied first denies it.
                    if not ranged and all(
                        peer in denied
                        for of_policy, _, denied, _, of_range in read
                        if peer in of_policy or of_range
                    ):
                        result.denied.add(
                            (peer, subject.id, direction)
                            if ingress
                            else (subject.id, peer, direction)
                        )
                closed |= decided
                ranged = ranged or any(of_policy[4] for of_policy in read)


@dataclass(frozen=True)
class _Summary:
    """What the rules of a policy do up to a Deny of every pod."""

    # A rule that is no Deny may decide for a pod whatever its peers and
    # ports are: an address range may hold the address of any pod.
    allows: bool
    passes: bool
    denies: bool
    every_pod: bool


def _summary(rules: tuple[Rule, ...]) -> _Summary:
    allows = passes = denies = False
    for rule in rules:
        if rule.action == ALLOW:
            allows = True
        elif rule.action == PASS:
            passes = True
        elif not rule.ports and EVERY_POD in rule.pods:
            return _Summary(allows, passes, True, True)
        else:
            denies = True
    return _Summary(allows, passes, denies, False)


def _of(policy: ClusterPolicy, direction: NetworkRule) -> tuple[Rule, ...]:
    return policy.ingress if direction is NetworkRule.INGRESS else policy.egress


def _order(policy: ClusterPolicy) -> tuple[bool, int]:
    """Policies of one order may be applied in any."""
    return policy.tier != ADMIN, policy.priority


def _deny_states(
    policies: list[ClusterPolicy],
    evaluator: _Evaluator,
    isolation: dict[str, dict[str, str]],
) -> dict[str, dict[str, str]]:
    """What a Deny covers on each workload, where one applies or may apply.

    isolation says whether a NetworkPolicy selects the pods of a workload,
    which ends the baseline tier for them. Policies of one priority are each
    read as the first, so a Deny of every pod holds only where none of them
    may admit a pod before it.
    """
    selected = {id(policy): evaluator.selected(policy.subject) for policy in policies}
    for policy in policies:
        # A policy that denies nothing records nothing here, whatever it
        # selects. The admin tier reports such a subject in any case.
        if selected[id(policy)][1] and any(
            rule.action == DENY for rule in policy.ingress + policy.egress
        ):
            evaluator.diagnose(policy, INCOMPLETE_SUBJECT)
    order = sorted({_order(policy) for policy in policies})
    states = {}
    for workload in evaluator.workloads:
        of_workload = {}
        for direction in (NetworkRule.INGRESS, NetworkRule.EGRESS):
            by_policy = isolation[workload.id][direction.value]
            # passed: a Pass of the admin tier may leave a pod to the
            # baseline tier. closed: the admin tier denies every other pod,
            # so its later rules decide for none.
            opened = passed = closed = denied = maybe = False
            state = None
            for baseline, priority in order:
                if baseline and by_policy == "isolated":
                    break
                if closed and not baseline:
                    continue
                every = opened_here = False
                for policy in policies:
                    if _order(policy) != (baseline, priority):
                        continue
                    named, unknown = selected[id(policy)]
                    if workload.id not in named | unknown:
                        continue
                    read = _summary(_of(policy, direction))
                    opened_here |= read.allows or (baseline and read.passes)
                    passed |= read.passes and not baseline
                    if workload.id in named and not (
                        baseline and by_policy != "unrestricted"
                    ):
                        denied = denied or read.denies
                        every = every or read.every_pod
                    else:
                        maybe = maybe or read.denies
                if every and not opened and not opened_here:
                    if baseline or not passed:
                        state = ALL_PODS
                        break
                    closed = True
                opened = opened or opened_here
            of_workload[direction.value] = state or (
                SOME if denied else NOT_KNOWN if maybe else NOT_DENIED
            )
        if set(of_workload.values()) != {NOT_DENIED}:
            states[workload.id] = of_workload
    return states


def _rule_record(rule: Rule, tier: str, order: list[int]) -> dict:
    peers: list[dict] = [record for pods in rule.pods for record in peer_records(*pods)]
    peers += [{"network": network} for network in rule.networks]
    return {
        "action": rule.action,
        "tier": tier.lower(),
        "order": order,
        "peers": peers,
        "ports": list(rule.ports),
    }


def _rule_records(policies: list[ClusterPolicy], direction: NetworkRule) -> list[dict]:
    """The rules of the policies that apply to a workload, without those that
    are read after every Deny.

    order holds the position of the group of policies that share a priority,
    and that of the policy in it. The policies of a group may be applied in
    any order. The priority itself is not recorded: only the order says what
    a rule decides.
    """
    groups = sorted({_order(policy) for policy in policies})
    in_group: Counter = Counter()
    placed = []
    for policy in sorted(
        policies, key=lambda item: (_order(item), item.kind, item.name)
    ):
        group = groups.index(_order(policy))
        for rule in _of(policy, direction):
            placed.append((group, in_group[group], policy.tier, rule))
        in_group[group] += 1
    denies = [
        (group, position, index)
        for index, (group, position, _, rule) in enumerate(placed)
        if rule.action == DENY
    ]
    return [
        _rule_record(rule, tier, [group, position])
        for index, (group, position, tier, rule) in enumerate(placed)
        if any(
            group < of_group
            or group == of_group
            and (position != of_policy or index <= of_rule)
            for of_group, of_policy, of_rule in denies
        )
    ]


def _record_rules(
    policies: list[ClusterPolicy],
    evaluator: _Evaluator,
    isolation: dict[str, dict[str, str]],
    result: Evaluation,
) -> None:
    """Record the rules of each workload that a Deny covers in part."""
    selected = {id(policy): evaluator.selected(policy.subject) for policy in policies}
    # Most workloads are the subject of the same policies.
    read: dict[tuple, list[dict] | str] = {}
    for workload, states in result.denies.items():
        for direction in (NetworkRule.INGRESS, NetworkRule.EGRESS):
            if states[direction.value] != SOME:
                continue
            open_to_baseline = isolation[workload][direction.value] == "unrestricted"
            applying = [
                policy
                for policy in policies
                if _of(policy, direction) and (policy.tier == ADMIN or open_to_baseline)
            ]
            if any(workload in selected[id(policy)][1] for policy in applying):
                # What comes before a Deny is not known. The scan has a gap
                # for the policy.
                continue
            applying = [
                policy for policy in applying if workload in selected[id(policy)][0]
            ]
            key = (direction, *map(id, applying))
            if key not in read:
                read[key] = bounded_record(_rule_records(applying, direction))
            result.rules.setdefault(workload, {})[direction.value] = read[key]


class _Passes:
    """The peers of the Pass rules that were read, for the Allow rules after
    them. A Pass hands its peers on to NetworkPolicy, so removing it gives
    them to a later Allow."""

    def __init__(self) -> None:
        self.read: list[dict] = []
        self.digest = sha256()

    def add(self, rule: Rule) -> None:
        for pods in rule.pods:
            for record in peer_records(*pods):
                entry = {**record, "ports": list(rule.ports)}
                if entry not in self.read[:MAX_PASSES]:
                    self.read.append(entry)
                    self.digest.update(json.dumps(entry, sort_keys=True).encode())

    def on(self, record: dict) -> dict:
        if not self.read:
            return record
        if len(self.read) > MAX_PASSES:
            return {**record, "after_pass": "sha256:" + self.digest.hexdigest()}
        return {**record, "after_pass": sorted_records(self.read)}


def _allowed(
    policies: list[ClusterPolicy], direction: NetworkRule, outside: OutsidePeers
) -> list[dict]:
    """What the Allow rules of policies of the admin tier select, with the
    Pass rules that may be read before each."""
    records = []
    passes = _Passes()
    for _, tied in groupby(sorted(policies, key=_order), key=_order):
        group = list(tied)
        for policy in group:
            # Any other policy of this priority may be read first.
            for other in group if len(group) > 1 else ():
                for rule in _of(other, direction) if other is not policy else ():
                    if rule.action == PASS:
                        passes.add(rule)
            for rule in _of(policy, direction):
                if rule.action == PASS:
                    passes.add(rule)
                elif rule.action == ALLOW:
                    records += [
                        passes.on(record)
                        for pods in rule.pods
                        for record in admitted_records(*pods, list(rule.ports), outside)
                    ]
    return records


def _record_admitted(
    policies: list[ClusterPolicy], evaluator: _Evaluator, result: Evaluation
) -> None:
    """Record what the Allow rules of the admin tier select, whatever an
    earlier Deny takes from it. A Deny is a record of its own."""
    selected = {
        id(policy): evaluator.selected(policy.subject)[0] for policy in policies
    }
    # Most workloads are the subject of the same policies.
    read: dict[tuple, list[dict]] = {}
    for workload in dict.fromkeys(item.id for item in evaluator.workloads):
        applying = [policy for policy in policies if workload in selected[id(policy)]]
        for direction in (NetworkRule.INGRESS, NetworkRule.EGRESS):
            key = (direction, *map(id, applying))
            if key not in read:
                read[key] = _allowed(applying, direction, evaluator.outside)
            if read[key]:
                result.admitted.setdefault(workload, {})[direction.value] = read[key]


def policy_node(policy: ClusterPolicy, outside: OutsidePeers) -> Node:
    """A policy that selects no workload of the scan, with what it gives every
    pod that it selects in the records of a workload. Removing it or changing
    it shows although no workload does."""
    denies = {}
    rules = {}
    peers = {}
    for direction in (NetworkRule.INGRESS, NetworkRule.EGRESS):
        read = _summary(_of(policy, direction))
        whole = read.every_pod and not read.allows and not read.passes
        denies[direction.value] = (
            ALL_PODS if whole else SOME if read.denies else NOT_DENIED
        )
        if denies[direction.value] == SOME:
            rules[direction.value] = bounded_record(_rule_records([policy], direction))
        if policy.tier == ADMIN:
            admitted = _allowed([policy], direction, outside)
            admitted += [
                {"network": network, "ports": list(rule.ports)}
                for rule in _of(policy, direction)
                if rule.action == ALLOW
                for network in rule.networks
            ]
            peers[direction.value] = bounded_record(
                sorted_records(
                    [
                        {key: held for key, held in entry.items() if key != "in_scan"}
                        for entry in admitted
                    ]
                )
            )
    return Node(
        f"{POLICY_PREFIX}{policy.kind}:{policy.name}",
        NodeType.BOUNDARY,
        policy.name,
        {
            "cluster_network_deny": denies,
            **({"cluster_network_rules": rules} if rules else {}),
            **({"network_peers": peers} if peers else {}),
            "policy_order": {"tier": policy.tier.lower(), "priority": policy.priority},
            "policy_subject": peer_records(*policy.subject),
        },
        [Evidence(file=policy.file, resource_name=policy.name)],
    )


def evaluate_cluster_policies(
    resources: list[dict],
    workloads: list[Workload],
    namespace_labels: dict[str, dict[str, str]],
    host_network: set[str],
    isolation: dict[str, dict[str, str]],
    outside: OutsidePeers,
    blocked: bool = False,
) -> Evaluation:
    """What the policies of the evaluated versions add to a scan.

    isolation holds the NetworkPolicy state of each workload. outside holds
    the peers of the NetworkPolicies of the scan that select none of its
    workloads, and takes those of these policies. blocked says
    that the scan holds a policy of these kinds in a version that is not
    evaluated. Its rules may come first, so nothing is read from the others
    either. The same holds for a policy with a part that is not read.
    """
    result = Evaluation()
    policies, result.gaps = _read(resources)
    subjects = [workload for workload in workloads if workload.id not in host_network]
    if result.gaps or blocked:
        result.evaluated = False
        # Neither the subject nor the rules of such a policy are read.
        result.denies = {
            workload.id: {"ingress": NOT_KNOWN, "egress": NOT_KNOWN}
            for workload in subjects
        }
        return result
    evaluator = _Evaluator(subjects, namespace_labels, result, outside)
    result.denies = _deny_states(policies, evaluator, isolation)
    _record_rules(policies, evaluator, isolation, result)
    admin = [policy for policy in policies if policy.tier == ADMIN]
    evaluator.declare(admin)
    _admin_tier(admin, evaluator, result)
    _record_admitted(admin, evaluator, result)
    result.nodes = list(evaluator.nodes.values())
    for policy in policies:
        named, unknown = evaluator.selected(policy.subject)
        if not named and (policy.tier == ADMIN or not unknown):
            evaluator.diagnose(policy, NO_SUBJECT)
        if not named and not unknown:
            result.nodes.append(policy_node(policy, outside))
    for (file, kind, name), diagnostics in sorted(evaluator.diagnostics.items()):
        for diagnostic in sorted(diagnostics):
            warnings.warn(
                terminal_text(f"{file}: {kind} {name}: {diagnostic}"), stacklevel=2
            )
            result.gaps.append(CoverageGap(UNRESOLVED, file, name, diagnostic))
    return result
