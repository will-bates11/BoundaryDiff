"""Privilege flags that a node holds through another node.

The flags of a role or policy describe its own rules or statements. Two kinds
of node hold more than their own record shows:

- A ClusterRole with an aggregationRule receives the rules of every
  ClusterRole that its selectors match.
- An identity holds what it is granted, and so does whatever assumes it.

Both are read from one graph, and neither reaches from one Kubernetes
environment of a scan into another: each is a cluster of its own. Artifacts
are untrusted input: a record that cannot be read selects nothing, and the
work is bounded.
"""

from collections.abc import Callable, Iterable
from typing import Any, Dict

from boundarydiff.model.boundary import Edge, EdgeType, Node
from boundarydiff.model.environment import split_environment

CLUSTER_ROLE_PREFIX = "boundary:rbac_cluster_role:"
SERVICE_ACCOUNT_PREFIX = "identity:sa:"
GROUP_PREFIX = "identity:group:"
BUILTIN_ADMIN = "rbac_builtin_admin"
GROUP_PREFIX = "identity:group:"
# Every label of every ClusterRole is looked at once per selector, so the
# work grows with the product of the two. Past this many lookups the
# remaining aggregated roles are taken to select every ClusterRole, which
# can only add flags.
MAX_SELECTOR_CHECKS = 1_000_000
# Stands for every ClusterRole of the graph in the map of parts.
EVERY_CLUSTER_ROLE = ""


def _selects(selector: Any, labels: Any) -> bool:
    """Whether a label selector of an aggregationRule matches the labels.

    Follows the Kubernetes LabelSelector: every requirement has to hold, and
    a selector without requirements matches every ClusterRole.
    """
    if selector is None:
        selector = {}
    if not isinstance(selector, dict):
        return False
    match = selector.get("matchLabels") or {}
    expressions = selector.get("matchExpressions") or []
    if not isinstance(match, dict) or not isinstance(expressions, list):
        return False
    if not match and not expressions:
        return True
    if not isinstance(labels, dict):
        return False
    for key, value in match.items():
        if not isinstance(value, str) or labels.get(key) != value:
            return False
    for expression in expressions:
        if not isinstance(expression, dict):
            return False
        key = expression.get("key")
        operator = expression.get("operator")
        values = expression.get("values") or []
        if not isinstance(key, str) or not isinstance(values, list):
            return False
        present = key in labels
        if operator == "In":
            held = present and labels[key] in values
        elif operator == "NotIn":
            held = not present or labels[key] not in values
        elif operator == "Exists":
            held = present
        elif operator == "DoesNotExist":
            held = not present
        else:
            return False
        if not held:
            return False
    return True


def _size(selector: Any) -> int:
    """Lookups that one evaluation of a selector can take."""
    if not isinstance(selector, dict):
        return 1
    size = 1
    match = selector.get("matchLabels")
    if isinstance(match, dict):
        size += len(match)
    expressions = selector.get("matchExpressions")
    for expression in expressions if isinstance(expressions, list) else []:
        values = expression.get("values") if isinstance(expression, dict) else None
        size += 1 + (len(values) if isinstance(values, list) else 0)
    return size


def _selectors(node: Node) -> list | None:
    """Selectors of an aggregated ClusterRole, and None for any other node."""
    rule = (node.metadata or {}).get("aggregation_rule")
    if rule is None:
        return None
    selectors = rule.get("clusterRoleSelectors") if isinstance(rule, dict) else None
    return selectors if isinstance(selectors, list) else []


def _spread(flags: Dict[str, set[str]], sources: Dict[str, list[str]]) -> None:
    """Add to each node the flags of its sources, until nothing changes.

    A node is looked at again only when one of its sources gained a flag, so
    a cycle ends and the work is bounded by the number of flags.
    """
    dependents: Dict[str, list[str]] = {}
    for node_id, from_ids in sources.items():
        for source in from_ids:
            dependents.setdefault(source, []).append(node_id)
    pending = [node_id for node_id, held in flags.items() if held]
    while pending:
        source = pending.pop()
        for dependent in dependents.get(source, ()):
            held = flags.setdefault(dependent, set())
            if not flags[source] <= held:
                held |= flags[source]
                pending.append(dependent)


def aggregated_flags(
    nodes: Dict[str, Node], own: Callable[[str, Node], Iterable[str]]
) -> Dict[str, frozenset[str]]:
    """Flags each aggregated ClusterRole receives from the roles it selects.

    own gives the flags of the rules of one node. A selected role that is
    itself aggregated passes on what it receives, as the cluster fills in its
    rules first. Only ClusterRoles of the graph are known: one that exists in
    the cluster alone adds nothing here. A role selects among the roles of
    its own environment.
    """
    parts = _aggregated_parts(nodes)
    if not parts:
        return {}
    flags = {
        node_id: set(own(node_id, node))
        for node_id, node in nodes.items()
        if node_id.startswith(CLUSTER_ROLE_PREFIX)
    }
    flags[EVERY_CLUSTER_ROLE] = set().union(*flags.values())
    _spread(flags, parts)
    received = {
        node_id: frozenset().union(*(flags[part] for part in selected))
        for node_id, selected in parts.items()
    }
    return {node_id: held for node_id, held in received.items() if held}


def with_parts(roles: Iterable[str], nodes: Dict[str, Node]) -> frozenset[str]:
    """The given roles and every ClusterRole whose rules they aggregate."""
    found = set(roles)
    parts = _aggregated_parts(nodes) if found else {}
    pending = list(found)
    while pending:
        for part in parts.get(pending.pop(), ()):
            if part == EVERY_CLUSTER_ROLE:
                return frozenset(
                    found | {i for i in nodes if i.startswith(CLUSTER_ROLE_PREFIX)}
                )
            if part not in found:
                found.add(part)
                pending.append(part)
    return frozenset(found)


def _aggregated_parts(nodes: Dict[str, Node]) -> Dict[str, list[str]]:
    """The ClusterRoles that each aggregated ClusterRole selects."""
    roles = [
        (node_id, node)
        for node_id, node in nodes.items()
        if node_id.startswith(CLUSTER_ROLE_PREFIX)
    ]
    parts: Dict[str, list[str]] = {}
    checks = 0
    for node_id, node in roles:
        selectors = _selectors(node)
        if selectors is None:
            continue
        checks += sum(map(_size, selectors)) * len(roles)
        if checks > MAX_SELECTOR_CHECKS:
            parts[node_id] = [EVERY_CLUSTER_ROLE]
            continue
        parts[node_id] = [
            other
            for other, candidate in roles
            if other != node_id
            and _environment(other) == _environment(node_id)
            and any(
                _selects(selector, (candidate.metadata or {}).get("aggregation_labels"))
                for selector in selectors
            )
        ]
    return parts


def _environment(node_id: str) -> str:
    """Environment that the ID of a ClusterRole carries, empty outside one."""
    return split_environment(node_id[len(CLUSTER_ROLE_PREFIX) :])[0]


def _is_masters(node_id: str) -> bool:
    """Whether a node is the group that every API server lets do anything,
    without a binding that a scan could hold."""
    return (
        node_id.startswith(GROUP_PREFIX)
        and split_environment(node_id[len(GROUP_PREFIX) :])[1] == "system:masters"
    )


def _groups(node_id: str) -> list[str]:
    """Groups that Kubernetes puts a service account in.

    They are the groups of its own environment, where the scan has several.
    """
    scope, separator, name = node_id[len(SERVICE_ACCOUNT_PREFIX) :].partition(":")
    environment, namespace = split_environment(scope)
    if not separator or not namespace or not name:
        return []
    return [
        f"{GROUP_PREFIX}{environment}system:authenticated",
        f"{GROUP_PREFIX}{environment}system:serviceaccounts",
        f"{GROUP_PREFIX}{environment}system:serviceaccounts:{namespace}",
    ]


def identity_flags(
    edges: Iterable[Edge], granted: Callable[[str], Iterable[str]]
) -> Dict[str, frozenset[str]]:
    """Flags of what each node is granted, itself or as an identity it assumes.

    granted gives the flags of the role or policy at the end of a grant. A
    grant is a relationship that crosses a boundary without exposure
    evidence, which is how a role binding and a policy attachment are
    recorded. A service account also holds what its groups are granted.
    """
    flags: Dict[str, set[str]] = {}
    assumed: Dict[str, list[str]] = {}
    for edge in edges:
        if edge.type == EdgeType.CROSSES_BOUNDARY and edge.exposure is None:
            held = set(granted(edge.to_node))
            if held:
                flags.setdefault(edge.from_node, set()).update(held)
        elif edge.type == EdgeType.ASSUMES_IDENTITY:
            assumed.setdefault(edge.from_node, []).append(edge.to_node)
    for node_id in {target for targets in assumed.values() for target in targets}:
        if _is_masters(node_id):
            flags.setdefault(node_id, set()).add(BUILTIN_ADMIN)
        if node_id.startswith(SERVICE_ACCOUNT_PREFIX):
            assumed.setdefault(node_id, []).extend(_groups(node_id))
    _spread(flags, assumed)
    return {node_id: frozenset(held) for node_id, held in flags.items() if held}
