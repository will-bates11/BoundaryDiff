import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Tuple

from boundarydiff.diff.diff import Diff, edge_key, narrowed_edges
from boundarydiff.diff.gateways import (
    is_gateway,
    is_public,
    reached_by_more,
    takes_from_more,
)
from boundarydiff.diff.host_access import (
    NAMESPACE_PREFIX,
    gained_host_access,
    pod_security_score,
)
from boundarydiff.diff.iam_grants import (
    about_none_of,
    access_may_widen,
    without_everyone,
)
from boundarydiff.diff.iam_grants import grant_changes as policy_changes
from boundarydiff.diff.network_peers import (
    admits_no_more,
    denies_kept,
    holds_entries,
    selects_all_of,
)
from boundarydiff.diff.privilege_reach import (
    aggregated_flags,
    identity_flags,
    with_parts,
)
from boundarydiff.diff.rbac_grants import grant_changes
from boundarydiff.diff.removed_denials import (
    IAM_POLICY_PREFIXES,
    Lost,
    RemovedDenials,
    lost_reason,
)
from boundarydiff.diff.unevaluated import (
    CHANGED_SCORE,
    KEPT_SCORE,
    REMOVED_SCORE,
    changed_reason,
    is_unevaluated,
    removed_reason,
    replacement,
)
from boundarydiff.model.boundary import (
    SERVICE_BACKEND,
    Admits,
    BoundaryGraph,
    Edge,
    EdgeType,
    ExposureState,
    NetworkRule,
    Node,
    NodeType,
)
from boundarydiff.model.coverage import (
    CoverageGap,
    changed_gaps,
    listed,
    new_excluded_inputs,
    removed_inputs,
)
from boundarydiff.model.environment import split_environment

SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

EDGE_BASE_SCORE = {
    EdgeType.CALLS: 2,
    EdgeType.READS: 3,
    EdgeType.WRITES: 3,
    EdgeType.ASSUMES_IDENTITY: 4,
    EdgeType.CROSSES_BOUNDARY: 4,
}

# The nodes that a scan creates for the internet and for every address. A
# relationship from one of them is public when it carries no exposure, which
# is how an artifact of an older version records it. Nothing else about a
# node ID or a name says that a source is public: a name is a convention and
# not evidence.
PUBLIC_NODES = frozenset(
    {"endpoint:public", "endpoint:cidr:0.0.0.0/0", "endpoint:cidr:::/0"}
)
PUBLIC_ENDPOINT = "endpoint:public"
# The basis of a relationship from there that a policy in effect gives.
OPEN_POLICY_BASIS = "Terraform resource policy that lets everyone in"
SENSITIVE_MARKERS = (
    "db",
    "database",
    "redis",
    "rds",
    "postgres",
    "postgresql",
    "mysql",
    "mongo",
    "mongodb",
    "sql",
    "s3",
    "bucket",
    "secret",
    "secrets",
    "kms",
)
WORD = re.compile(r"[a-z0-9]+")


# Added to a workload's score when it loses NetworkPolicy isolation. Ingress
# weighs more because every peer can then reach the workload.
ISOLATION_LOSS_SCORE = {"ingress": 6, "egress": 3}


# Added to a workload's score for each step by which a Deny of a cluster-wide
# network policy covers less: from every pod to some, and from some to none.
# The peers of such a rule are pods, so it weighs no more than the isolation
# of a NetworkPolicy.
CLUSTER_DENY_STEP_SCORE = {"ingress": 3, "egress": 1}
CLUSTER_DENY_RANK = {"some": 1, "all_pods": 2}


# Added once when a role or policy carries any privilege flag, and once when
# a grant reaches every caller.
PRIVILEGE_SCORE = 3
BROAD_SUBJECT_SCORE = 3
IAM_PRIVILEGES = {
    "all_actions",
    "aws_managed_admin",
    "google_basic_role",
    "iam_escalation",
    "iam_exec",
    "iam_secrets",
    "service_wildcard",
    "wildcard_principal",
    "wildcard_subject",
}
# These say who may use a role, not what the role may do, so they are not
# passed on to whatever assumes the role.
NOT_GRANTED = frozenset({"wildcard_principal", "wildcard_subject"})
BUILTIN_ADMIN_CLUSTER_ROLES = {"cluster-admin", "admin", "edit"}
BROAD_SUBJECTS = {
    "identity:group:system:authenticated",
    "identity:group:system:serviceaccounts",
    "identity:group:system:unauthenticated",
    "identity:user:system:anonymous",
}
EXEC_RESOURCES = {"pods/exec", "pods/attach", "*/exec", "*/attach"}
TOKEN_RESOURCES = {"serviceaccounts/token", "*/token"}
# The API of the kubelet, which runs commands in every pod of a node.
NODE_RESOURCES = {"nodes/proxy", "*/proxy"}
# What the API server sends each request to, or lets change it.
WEBHOOK_RESOURCES = {
    "mutatingadmissionpolicies",
    "mutatingadmissionpolicybindings",
    "mutatingwebhookconfigurations",
    "validatingwebhookconfigurations",
}
WORKLOAD_RESOURCES = {
    "cronjobs",
    "daemonsets",
    "deployments",
    "jobs",
    "pods",
    "replicasets",
    "replicationcontrollers",
    "statefulsets",
}
CHANGING_VERBS = {"create", "patch", "update", "*"}
SUBJECT_PREFIXES = ("identity:group:", "identity:user:")
CLUSTER_ROLE_PREFIX = "boundary:rbac_cluster_role:"
ROLE_PREFIX = "boundary:rbac_role:"
RBAC_ROLE_PREFIXES = (CLUSTER_ROLE_PREFIX, ROLE_PREFIX)
NODE_ID_COLLISION = "k8s.node_id_collision"
IAM_NODE_PREFIXES = (
    "boundary:iam_policy:",
    "boundary:iam_policy_inline:",
    "identity:iam_role:",
)
ROLE_NODE_PREFIX = "identity:iam_role:"
PERMISSIONS_BOUNDARY = "permissions_boundary"
# The node of that policy, where the scan holds it.
BOUNDARY_POLICY = "permissions_boundary_policy"
TERRAFORM_COLLISION = "terraform.node_id_collision"
# The parts of a modified node that its grant counts account for. Anything
# else that differs is a change the counts say nothing about.
ROLE_PARTS = frozenset({"rules"})
# The hash is of the document the statements were read from, and the
# privilege flags are a second reading of it. A flag that is gained keeps the
# head score in score_node.
POLICY_PARTS = frozenset({"policy_sha256", "policy_statements", "privileges"})
# Score of a modified Role or ClusterRole whose change adds no grant.
NOT_WIDENED_SCORE = 1
# The nodes of a scan that stand for pods outside it.
OUTSIDE_PEER_PREFIXES = ("endpoint:namespace:", "endpoint:pods:")
# The nodes of the network policies that select no workload of the scan.
NAMESPACED_POLICY_PREFIX = "boundary:network_policy:"
CLUSTER_POLICY_PREFIX = "boundary:cluster_network_policy:"
NETWORK_POLICY_PREFIXES = (NAMESPACED_POLICY_PREFIX, CLUSTER_POLICY_PREFIX)
POLICY_CHANGES = {
    "subject_narrowed": "it is not shown to select all the pods that it selected",
    "subject_widened": "it may admit its peers to more pods",
    "policy_order_changed": "it is read in another order",
}
# Added to a node that was a datastore and no longer is. The type comes from
# the scanned source, so the change under review is what says so, and every
# later call to the node scores lower for it.
DATASTORE_RETYPED_SCORE = 3
# Score of an IAM policy that is gone with a Deny, which is that of a policy
# that is new.
REMOVED_POLICY_SCORE = 3
# Added to an IAM policy that may allow more on a datastore that it reached
# before: what a new relationship to that datastore gains.
DATASTORE_ACCESS_SCORE = 3
# Least score of a policy that may let more through as the permissions boundary
# of a privileged role: that of the role when its boundary is another one.
OPENED_BOUNDARY_SCORE = 4 + PRIVILEGE_SCORE
# The types of datastore that IAM alone lets in -> the services of the actions.
DATASTORE_SERVICES = {
    "aws_db_instance": frozenset({"rds-db"}),
    "aws_db_proxy": frozenset({"rds-db"}),
    "aws_dsql_cluster": frozenset({"dsql"}),
    "aws_dynamodb_table": frozenset({"dynamodb"}),
    "aws_keyspaces_table": frozenset({"cassandra"}),
    "aws_rds_cluster": frozenset({"rds-data", "rds-db"}),
    "aws_s3_bucket": frozenset({"s3"}),
    "aws_s3_directory_bucket": frozenset({"s3express"}),
    "aws_s3tables_table_bucket": frozenset({"s3tables"}),
    "aws_s3vectors_vector_bucket": frozenset({"s3vectors"}),
    "aws_timestreamwrite_table": frozenset({"timestream"}),
}
# The services of the actions that reach what holds data or a secret, or that
# manage it. The name of a policy about one of them still counts.
DATA_SERVICES = frozenset().union(
    *DATASTORE_SERVICES.values(),
    {
        "aoss",
        "dax",
        "docdb-elastic",
        "elasticache",
        "elasticfilesystem",
        "es",
        "kafka",
        "kafka-cluster",
        "kms",
        "memorydb",
        "neptune-db",
        "neptune-graph",
        "rds",
        "redshift",
        "redshift-data",
        "redshift-serverless",
        "secretsmanager",
        "ssm",
    },
)
IAM_ROLE_PREFIX = "identity:iam_role:"
# Added to a bucket or table whose own policy is new, changed or removed.
RESOURCE_POLICY_SCORE = 2


def broad_subject(node_id: str) -> bool:
    """Whether a subject of a binding stands for everyone, or for everyone
    who is signed in. It does in each Kubernetes environment of a scan."""
    for prefix in SUBJECT_PREFIXES:
        if node_id.startswith(prefix):
            name = split_environment(node_id[len(prefix) :])[1]
            return prefix + name in BROAD_SUBJECTS
    return False


def _names(value: Any) -> set[str]:
    if not isinstance(value, list):
        return set()
    return {item.lower() for item in value if isinstance(item, str)}


def _rbac_privileges(rules: Any) -> set[str]:
    flags: set[str] = set()
    for rule in rules if isinstance(rules, list) else []:
        if not isinstance(rule, dict):
            continue
        verbs = _names(rule.get("verbs"))
        resources = _names(rule.get("resources"))
        if "*" in verbs:
            flags.add("rbac_wildcard_verbs")
        if "*" in resources:
            flags.add("rbac_wildcard_resources")
        if "secrets" in resources and verbs & {"get", "list", "watch", "*"}:
            flags.add("rbac_secrets")
        # RBAC takes "*/exec" for that subresource of every resource. It has no
        # such form for the subresources of one resource.
        if resources & EXEC_RESOURCES and verbs & {"create", "get", "*"}:
            flags.add("rbac_exec")
        if verbs & {"bind", "escalate", "impersonate"}:
            flags.add("rbac_escalation")
        if resources & TOKEN_RESOURCES and verbs & {"create", "*"}:
            flags.add("rbac_token")
        if resources & NODE_RESOURCES and verbs & {"create", "get", "*"}:
            flags.add("rbac_nodes")
        if resources & WEBHOOK_RESOURCES and verbs & CHANGING_VERBS:
            flags.add("rbac_webhooks")
    return flags


def starts_workloads(node: Node) -> bool:
    """Whether a role can create or change what runs as a service account.

    It is said and not scored: any role that deploys something can."""
    rules = (node.metadata or {}).get("rules")
    return any(
        isinstance(rule, dict)
        and _names(rule.get("resources")) & WORKLOAD_RESOURCES
        and _names(rule.get("verbs")) & CHANGING_VERBS
        for rule in (rules if isinstance(rules, list) else [])
    )


def reached_services(edges: Iterable[Edge]) -> Dict[str, frozenset[str]]:
    """Policy -> the services of the datastores that it is related to."""
    found: Dict[str, frozenset[str]] = {}
    for edge in edges:
        kind = edge.to_node.removeprefix("datastore:").partition(":")[0]
        services = DATASTORE_SERVICES.get(kind, frozenset())
        found[edge.from_node] = found.get(edge.from_node, frozenset()) | services
    return found


def datastore_access_widened(
    previous: Node | None, node: Node, services: frozenset[str]
) -> bool:
    """Whether a policy that reaches datastores may let more through to them."""
    if previous is None or not services or not node.id.startswith(IAM_POLICY_PREFIXES):
        return False
    before, after = previous.metadata or {}, node.metadata or {}
    return any(
        before.get(part) != after.get(part)
        for part in ("policy_sha256", "policy_statements")
    ) and access_may_widen(
        before.get("policy_statements"), after.get("policy_statements"), services
    )


def policy_not_in_scan(node: Node | None) -> bool:
    """Whether a policy is known by its name alone."""
    return node is not None and (node.metadata or {}).get("policy_not_in_scan") is True


def _own_privileges(node_id: str, node: Node | None) -> set[str]:
    """Privilege flags that the record of one role or policy node shows.

    Artifacts are untrusted input, so only flags this version defines are
    reported and malformed metadata yields none.
    """
    metadata = (node.metadata if node else None) or {}
    flags = _rbac_privileges(metadata.get("rules"))
    declared = metadata.get("privileges")
    if isinstance(declared, list):
        flags.update(
            item
            for item in declared
            if isinstance(item, str) and item in IAM_PRIVILEGES
        )
    # The built-in roles exist in every cluster and are rarely declared.
    if (
        node_id.startswith(CLUSTER_ROLE_PREFIX)
        and split_environment(node_id[len(CLUSTER_ROLE_PREFIX) :])[1]
        in BUILTIN_ADMIN_CLUSTER_ROLES
    ):
        flags.add("rbac_builtin_admin")
    return flags


@dataclass(frozen=True)
class Reach:
    """Privilege flags that nodes of one graph hold through other nodes.

    aggregated holds, for a ClusterRole with an aggregationRule, the flags of
    the ClusterRoles it selects. identities holds, for a node, the flags of
    what it is granted, itself or as an identity it assumes. everyone holds the
    roles that are granted to every caller, with the roles that they aggregate.
    """

    aggregated: Dict[str, frozenset[str]] = field(default_factory=dict)
    identities: Dict[str, frozenset[str]] = field(default_factory=dict)
    everyone: frozenset[str] = frozenset()
    # The roles and policies whose content says that they are no way to a
    # datastore, so that their names say nothing.
    harmless: frozenset[str] = frozenset()


def graph_reach(nodes: Dict[str, Node], edges: Iterable[Edge]) -> Reach:
    """Read from one graph what its nodes hold through other nodes."""
    aggregated = aggregated_flags(nodes, _own_privileges)
    edges = list(edges)
    everyone = {
        edge.to_node
        for edge in edges
        if edge.type == EdgeType.CROSSES_BOUNDARY
        and edge.exposure is None
        and broad_subject(edge.from_node)
    }

    def granted(node_id: str) -> set[str]:
        held = _own_privileges(node_id, nodes.get(node_id))
        return (held | aggregated.get(node_id, frozenset())) - NOT_GRANTED

    return Reach(
        aggregated,
        identity_flags(edges, granted),
        with_parts(everyone, nodes),
        without_datastores(nodes, edges),
    )


def without_datastores(nodes: Dict[str, Node], edges: List[Edge]) -> frozenset[str]:
    """The roles and policies that were read and reach no datastore.

    A policy counts when it names every action that it allows and none is of
    a service that holds data, and an IAM role when it has policies and each
    of them counts. The rules of an RBAC role are about a cluster alone, and
    what they allow on its secrets is a privilege flag. An aggregated role
    takes rules from others, which a scan may not hold.
    """

    def is_harmless(node: Node) -> bool:
        metadata = node.metadata or {}
        if node.id.startswith(IAM_POLICY_PREFIXES):
            return about_none_of(metadata.get("policy_statements"), DATA_SERVICES)
        return (
            node.id.startswith(RBAC_ROLE_PREFIXES)
            and isinstance(metadata.get("rules"), list)
            and "aggregation_rule" not in metadata
        )

    harmless = {node.id for node in nodes.values() if is_harmless(node)}
    policies: Dict[str, List[str]] = {}
    for edge in edges:
        if edge.from_node.startswith(IAM_ROLE_PREFIX) and edge.to_node.startswith(
            IAM_POLICY_PREFIXES
        ):
            policies.setdefault(edge.from_node, []).append(edge.to_node)
    return frozenset(harmless).union(
        role for role, held in policies.items() if harmless.issuperset(held)
    )


def node_privileges(
    node_id: str, node: Node | None, reach: Reach | None = None
) -> List[str]:
    """Privilege flags of a role or policy node.

    With reach, an aggregated ClusterRole also has the flags of the roles it
    selects in that graph.
    """
    flags = _own_privileges(node_id, node)
    if reach is not None:
        flags |= reach.aggregated.get(node_id, frozenset())
    return sorted(flags)


def severity_from_score(score: int) -> str:
    if score >= 9:
        return "critical"
    if score >= 6:
        return "high"
    if score >= 3:
        return "medium"
    return "low"


def matches_marker(identifier: str, markers: Iterable[str]) -> bool:
    """Whether the name at the end of a node ID carries one of the markers.

    A marker of letters and digits has to be a whole word of the name, so
    "db" matches orders-db and not feedback. Any other marker, such as a
    CIDR, has to be the whole name. The Kubernetes namespace or Terraform
    directory in front of the name says where a resource is declared, not
    what it is, and is not matched.
    """
    candidate = (identifier or "").lower()
    name = candidate.rsplit(":", 1)[-1].rsplit("/", 1)[-1]
    words = set(WORD.findall(name))
    for marker in markers:
        marker = marker.strip().lower()
        if WORD.fullmatch(marker):
            if marker in words:
                return True
        elif candidate == marker or candidate.endswith((f":{marker}", f"/{marker}")):
            return True
    return False


# How a boundary is related to a datastore that it decides the access to: a
# security group that the datastore is in, and a policy that allows reading
# or writing it.
AROUND_DATASTORE = frozenset(
    {EdgeType.CROSSES_BOUNDARY, EdgeType.READS, EdgeType.WRITES}
)


def datastore_boundaries(
    node_lookup: Dict[str, Node], edges: Iterable[Edge]
) -> frozenset[str]:
    """Boundaries that a datastore is behind: its security groups, and the
    IAM policies that allow reading or writing it.

    A boundary decides what reaches its members, so a relationship into one
    is a path to the datastore inside it. Only a boundary counts: a workload
    or an endpoint with a relationship to a datastore is a caller of it.
    """

    def typed(node_id: str, node_type: NodeType) -> bool:
        node = node_lookup.get(node_id)
        return node is not None and node.type == node_type

    return frozenset(
        edge.from_node
        for edge in edges
        if edge.type in AROUND_DATASTORE
        and edge.exposure is None
        and typed(edge.from_node, NodeType.BOUNDARY)
        and typed(edge.to_node, NodeType.DATASTORE)
    )


def _is_sensitive_destination(
    node_id: str,
    node_lookup: Dict[str, Node],
    previous_nodes: Dict[str, Node] | None = None,
    boundaries: frozenset[str] = frozenset(),
    harmless: frozenset[str] = frozenset(),
) -> bool:
    if node_id in boundaries:
        return True
    # What the base called a datastore stays one for the change that retypes
    # it, so a change cannot lower the score of a call that it adds.
    for nodes in (node_lookup, previous_nodes or {}):
        node = nodes.get(node_id)
        if node and node.type == NodeType.DATASTORE:
            return True
    return node_id not in harmless and matches_marker(node_id, SENSITIVE_MARKERS)


def _openness(edge: Edge) -> int:
    """How far away the callers of a relationship can be."""
    if edge.exposure is None:
        return 0
    return 1 + [
        ExposureState.PRIVATE,
        ExposureState.UNKNOWN,
        ExposureState.PUBLIC,
    ].index(edge.exposure.state)


def score_edge(
    edge: Edge,
    node_lookup: Dict[str, Node],
    reach: Reach | None = None,
    previous_nodes: Dict[str, Node] | None = None,
    boundaries: frozenset[str] = frozenset(),
) -> Tuple[int, List[str]]:
    """Score a relationship. reach is what graph_reach read from its graph.

    previous_nodes holds the base side of the nodes that the change removes
    or modifies, and boundaries is what datastore_boundaries read from the
    head graph.
    """
    score = EDGE_BASE_SCORE.get(edge.type, 1)
    signals: List[str] = [f"edge_type={edge.type.value}"]

    if edge.exposure is not None:
        signals.append(f"exposure={edge.exposure.state.value}")
        public_source = edge.exposure.state == ExposureState.PUBLIC
    else:
        public_source = edge.from_node in PUBLIC_NODES
    if edge.admits is not None:
        signals.append(f"admits={edge.admits.value}")
        # The endpoint is on the internet, and its access policy turns away
        # every request but those of its principals or addresses.
        public_source = public_source and edge.admits == Admits.ANYONE
    if public_source:
        score += 4
        signals.append("public_source")

    if edge.type == EdgeType.ASSUMES_IDENTITY:
        score += 2
        signals.append("identity_assumption")
        if privileged := held_privileges(reach, [edge.to_node]):
            score += PRIVILEGE_SCORE
            signals.extend(privileged)

    if _is_sensitive_destination(
        edge.to_node,
        node_lookup,
        previous_nodes,
        boundaries,
        reach.harmless if reach else frozenset(),
    ):
        score += 3
        signals.append("sensitive_destination")

    if edge.type == EdgeType.CROSSES_BOUNDARY and edge.exposure is None:
        privileges = node_privileges(edge.to_node, node_lookup.get(edge.to_node), reach)
        if privileges:
            score += PRIVILEGE_SCORE
            signals.extend(f"privilege={flag}" for flag in privileges)
        if policy_not_in_scan(node_lookup.get(edge.to_node)):
            signals.append("policy_not_in_scan")
        if reach and reach.aggregated.get(edge.to_node):
            signals.append("aggregated_privilege")
        if broad_subject(edge.from_node):
            score += BROAD_SUBJECT_SCORE
            signals.append("broad_subject")
        if edge.reason == "ClusterRoleBinding grants permissions":
            score += 1
            signals.append("cluster_scope")

    # Decided by the parser that read the rule. A reason holds names from the
    # scanned input, so its words decide nothing.
    if edge.network_rule is not None:
        score += 1
        signals.append("network_exposure_rule")

    return min(score, 10), signals


def _network_isolation(node: Node | None) -> Dict[str, Any]:
    state = (node.metadata or {}).get("network_isolation") if node else None
    return state if isinstance(state, dict) else {}


def lost_isolation(previous: Node | None, node: Node) -> List[Tuple[str, str]]:
    """Directions in which a node was isolated before and is not now.

    Artifacts are untrusted input. A head state that is missing or malformed
    is reported as unknown and counts as lost, so it cannot hide a removal.
    """
    if previous is None:
        return []
    return [
        (direction, isolation_state(node, direction))
        for direction in ISOLATION_LOSS_SCORE
        if _was_isolated(previous, direction, isolation_state(node, direction))
    ]


def _was_isolated(previous: Node, direction: str, state: str) -> bool:
    """Whether the isolation of a node is lost with a state.

    A state is unknown where a NetworkPolicy selects the pods, or may, and
    the scan cannot say what that comes to. One that is unrestricted later has
    lost that policy. On the host network there was nothing to lose.
    """
    before = _network_isolation(previous).get(direction)
    if before == "isolated":
        return state != "isolated"
    return (
        before == "unknown"
        and state == "unrestricted"
        and not (previous.metadata or {}).get("host_network")
    )


def _cluster_deny(node: Node | None, direction: str) -> str:
    """all_pods, some or none, and unknown for anything else an artifact
    holds. A scan writes the record only where a Deny applies or may apply,
    so a node without it has none."""
    record = (node.metadata or {}).get("cluster_network_deny") if node else None
    if record is None:
        return "none"
    state = record.get(direction, "none") if isinstance(record, dict) else None
    return state if state in ("all_pods", "some", "none") else "unknown"


def lost_cluster_deny(previous: Node | None, node: Node) -> List[Tuple[str, str, str]]:
    """Directions in which a cluster-wide Deny covered more before than now,
    with both states.

    Artifacts are untrusted input. A head state that is malformed is reported
    as unknown and counts as lost, so it cannot hide a removal. Only a state
    of the base that establishes a Deny can be lost.
    """
    lost = []
    for direction in CLUSTER_DENY_STEP_SCORE:
        before = _cluster_deny(previous, direction)
        after = _cluster_deny(node, direction)
        if CLUSTER_DENY_RANK.get(before, 0) > CLUSTER_DENY_RANK.get(after, 0):
            lost.append((direction, before, after))
    return lost


def _network_record(node: Node | None, part: str, direction: str) -> Any:
    """What a scan recorded of the policies of one direction: entries, or the
    digest of a record that was too long. None for anything else."""
    record = (node.metadata or {}).get(part) if node else None
    value = record.get(direction) if isinstance(record, dict) else None
    if isinstance(value, list):
        return value
    return value if isinstance(value, str) and value.startswith("sha256:") else None


def widened_peers(previous: Node | None, node: Node) -> List[str]:
    """Directions in which the policies of a workload are not shown to admit
    only pods that they admitted before.

    A workload that no policy selected was open to every peer, and one that
    is no longer isolated is reported for that. Behind a cluster-wide Deny of
    every pod nothing is admitted. A base without the record is an artifact of
    an earlier version, or had such a Deny, and says nothing.
    """
    widened = []
    lost = {direction for direction, _ in lost_isolation(previous, node)}
    for direction in ISOLATION_LOSS_SCORE:
        before = _network_record(previous, "network_peers", direction)
        if (
            before is not None
            and direction not in lost
            and _cluster_deny(node, direction) != "all_pods"
            and not admits_no_more(
                before,
                _network_record(node, "network_peers", direction),
                shown_elsewhere=True,
            )
        ):
            widened.append(direction)
    return widened


def narrowed_cluster_deny(previous: Node | None, node: Node) -> List[str]:
    """Directions in which a cluster-wide Deny covers some pods on both sides
    and is not shown to cover all of those that it covered before."""
    narrowed = []
    for direction in CLUSTER_DENY_STEP_SCORE:
        before = _network_record(previous, "cluster_network_rules", direction)
        if (
            before is not None
            and _cluster_deny(previous, direction) == "some"
            and _cluster_deny(node, direction) == "some"
            and not denies_kept(
                before, _network_record(node, "cluster_network_rules", direction)
            )
        ):
            narrowed.append(direction)
    return narrowed


def admitted_before(edge: Edge, previous: Node | None, node: Node | None) -> bool:
    """Whether a new relationship with pods outside the scan is access that
    the policies of the workload granted before.

    A selector that is narrowed until it takes no workload of the scan gets a
    node for the pods that are left. The records say that nothing was added:
    every selector of the head is covered by one of the base, and no
    cluster-wide Deny that kept them out covers less.
    """
    if edge.network_rule is None or previous is None or node is None:
        return False
    direction = edge.network_rule.value
    peer = edge.from_node if direction == "ingress" else edge.to_node
    if not peer.startswith(OUTSIDE_PEER_PREFIXES):
        return False
    before = _network_record(previous, "network_peers", direction)
    denied = _cluster_deny(previous, direction)
    return (
        before is not None
        and isolation_state(previous, direction) == "isolated"
        and isolation_state(node, direction) == "isolated"
        and admits_no_more(before, _network_record(node, "network_peers", direction))
        and (
            denied == "none"
            or denied in CLUSTER_DENY_RANK
            and direction not in {item[0] for item in lost_cluster_deny(previous, node)}
            and direction not in narrowed_cluster_deny(previous, node)
        )
    )


def isolation_state(node: Node | None, direction: str) -> str:
    """isolated or unrestricted, and unknown for anything else an artifact holds."""
    state = _network_isolation(node).get(direction)
    return state if state in ("isolated", "unrestricted") else "unknown"


def isolation_scope(node: Node) -> str | None:
    """Namespace of a workload that records NetworkPolicy isolation, as its
    ID holds it: within its environment where the scan has several.

    Only Kubernetes workloads carry the record. A node without it, such as a
    Terraform workload, is not subject to NetworkPolicy and yields None.
    """
    parts = node.id.split(":")
    if len(parts) != 3 or parts[0] != "workload":
        return None
    return parts[1] if "network_isolation" in (node.metadata or {}) else None


def isolation_namespace(node: Node) -> str | None:
    """Namespace of such a workload by its name in the cluster, which is the
    same in every environment."""
    scope = isolation_scope(node)
    return None if scope is None else split_environment(scope)[1]


class RemovedIsolation:
    """The workloads that a change removes, by the isolation that they had.

    Isolation is compared by node ID, so a workload that is renamed away from
    its NetworkPolicy has no earlier state. It is compared with the workloads
    that the change removes from the same namespace of the same environment.
    """

    def __init__(self, removed: Iterable[Node]) -> None:
        self._by_scope: Dict[str, List[Node]] = {}
        for node in removed:
            scope = isolation_scope(node)
            if scope is not None:
                self._by_scope.setdefault(scope, []).append(node)
        # The new workloads of a namespace share a few states, and all that
        # was removed is gone through once for each.
        self._known: Dict[Tuple[str, Tuple[str, ...]], Tuple[Any, str]] = {}

    def unreplaced(self, node: Node) -> Tuple[List[Tuple[str, str]], str]:
        """The directions in which a new workload is open where a removed one
        was not, with the new state, and the removed workloads that were
        isolated in them, as text."""
        scope = isolation_scope(node)
        if scope is None or scope not in self._by_scope:
            return [], ""
        states = tuple(isolation_state(node, name) for name in ISOLATION_LOSS_SCORE)
        if (scope, states) not in self._known:
            directions: List[Tuple[str, str]] = []
            isolated: set[str] = set()
            for direction, state in zip(ISOLATION_LOSS_SCORE, states):
                were = [
                    item.id
                    for item in self._by_scope[scope]
                    if _was_isolated(item, direction, state)
                ]
                if were:
                    directions.append((direction, state))
                    isolated.update(were)
            self._known[scope, states] = directions, listed(sorted(isolated))
        return self._known[scope, states]


def _policy_scope(node_id: str) -> str:
    """The namespace of a network policy node, within its environment, and
    the environment alone for a policy of the whole cluster."""
    if node_id.startswith(NAMESPACED_POLICY_PREFIX):
        return node_id[len(NAMESPACED_POLICY_PREFIX) :].rpartition(":")[0]
    return split_environment(node_id[len(CLUSTER_POLICY_PREFIX) :])[0]


def _denied_steps(node: Node, direction: str) -> int:
    return CLUSTER_DENY_RANK.get(_cluster_deny(node, direction), 0)


def policy_losses(node: Node) -> List[Tuple[str, int]]:
    """What the pods that a network policy selects lose without it, as each
    direction with its score."""
    losses = []
    for direction, score in ISOLATION_LOSS_SCORE.items():
        lost = score if isolation_state(node, direction) == "isolated" else 0
        lost += CLUSTER_DENY_STEP_SCORE[direction] * _denied_steps(node, direction)
        if lost:
            losses.append((direction, lost))
    return losses


def _policy_part(node: Node, part: str) -> Any:
    return (node.metadata or {}).get(part)


def policy_rewritten(previous: Node | None, node: Node) -> List[Tuple[str, int]]:
    """How the change of a network policy node may weaken it apart from its
    rules, as signals with their scores: it selects fewer pods, admits peers
    to more of them, or is read in another place."""
    if previous is None or not node.id.startswith(NETWORK_POLICY_PREFIXES):
        return []
    signals = []
    before, after = (_policy_part(item, "policy_subject") for item in (previous, node))
    if not selects_all_of(before, after):
        lost = sum(score for _, score in policy_losses(previous))
        signals.append(("subject_narrowed", lost))
    admitting = [
        direction
        for direction in ISOLATION_LOSS_SCORE
        if _network_record(node, "network_peers", direction)
    ]
    widened = sum(CLUSTER_DENY_STEP_SCORE[direction] for direction in admitting)
    if admitting and not selects_all_of(after, before):
        signals.append(("subject_widened", widened))
    if _policy_part(previous, "policy_order") != _policy_part(node, "policy_order"):
        steps = sum(
            CLUSTER_DENY_STEP_SCORE[direction]
            for direction in CLUSTER_DENY_STEP_SCORE
            if direction in admitting or _denied_steps(previous, direction)
        )
        signals.append(("policy_order_changed", steps))
    return signals


def _stands_for(policy: Node, other: Node) -> bool:
    """Whether another node of the head shows what a removed network policy
    gave: the same policy under another name, or a workload that it selects
    now, which has the records in its place."""
    if other.id.startswith(NETWORK_POLICY_PREFIXES):
        return (
            _policy_scope(other.id) == _policy_scope(policy.id)
            and other.id.startswith(CLUSTER_POLICY_PREFIX)
            == policy.id.startswith(CLUSTER_POLICY_PREFIX)
            and not lost_isolation(policy, other)
            and not lost_cluster_deny(policy, other)
            and not widened_peers(policy, other)
            and not narrowed_cluster_deny(policy, other)
            and not policy_rewritten(policy, other)
        )
    scope = isolation_scope(other)
    if scope is None:
        return False
    if policy.id.startswith(NAMESPACED_POLICY_PREFIX):
        return scope == _policy_scope(policy.id) and all(
            holds_entries(
                *(
                    _network_record(item, "network_peers", direction)
                    for item in (policy, other)
                )
            )
            for direction, _ in policy_losses(policy)
        )
    return split_environment(scope)[0] == _policy_scope(policy.id) and all(
        _denied_steps(other, direction) for direction, _ in policy_losses(policy)
    )


def removed_policy_finding(
    policy: Node, changed: Iterable[Node]
) -> Dict[str, Any] | None:
    """The finding for a network policy that is gone from the graph, when it
    isolated or denied anything. changed holds the new nodes of the head."""
    losses = policy_losses(policy)
    if not losses:
        return None
    replaced = next((item for item in changed if _stands_for(policy, item)), None)
    signals = [f"node_type={policy.type.value}"]
    score = NOT_WIDENED_SCORE
    if replaced is not None:
        signals.append("network_policy_replaced")
        reason = f"network policy has no node of its own now: {replaced.id} shows it"
    else:
        score += sum(lost for _, lost in losses)
        signals.extend(f"network_policy_removed={direction}" for direction, _ in losses)
        reason = "network policy removed: it restricted " + " and ".join(
            direction for direction, _ in losses
        )
    score = min(score, 10)
    return {
        "kind": "node",
        "change": "removed",
        "id": policy.id,
        "node_type": policy.type.value,
        "score": score,
        "severity": severity_from_score(score),
        "signals": signals,
        "reason": reason,
    }


def changed_parts(previous: Node, node: Node) -> List[str]:
    """What differs between the two sides of a modified node."""
    parts = [
        part
        for part in ("type", "name")
        if getattr(previous, part) != getattr(node, part)
    ]
    before = previous.metadata or {}
    after = node.metadata or {}
    parts.extend(
        sorted(
            str(key) for key in {*before, *after} if before.get(key) != after.get(key)
        )
    )
    return parts


def _own_rules_decide(metadata: Dict[str, Any]) -> bool:
    """Whether the rules of a ClusterRole node are all that it grants.

    A ClusterRole with an aggregationRule has its rules filled in by the
    cluster. Its labels have to be on record as well, because a label can add
    its rules to another ClusterRole: a node of a version that did not record
    them, or whose labels were not a mapping, says nothing about that.
    """
    return "aggregation_rule" not in metadata and isinstance(
        metadata.get("aggregation_labels"), dict
    )


def role_grant_changes(previous: Node | None, node: Node) -> Tuple[int, int] | None:
    """Grants a modified Role or ClusterRole gains and loses, when both are known.

    A wrong answer here would let a widening pass as a narrowing, so anything
    the two nodes do not settle is left unknown. Only the first declaration
    of a role is read, so a role declared twice may grant more than its node
    says. See merged_roles for the case that the evidence of a node does not
    show.
    """
    if previous is None:
        return None
    before = previous.metadata or {}
    after = node.metadata or {}
    if "rules" not in before or "rules" not in after:
        return None
    if before["rules"] == after["rules"]:
        return None
    if node.id.startswith(CLUSTER_ROLE_PREFIX):
        if not (_own_rules_decide(before) and _own_rules_decide(after)):
            return None
    elif not node.id.startswith(ROLE_PREFIX):
        return None
    if len(previous.evidence) > 1 or len(node.evidence) > 1:
        return None
    return grant_changes(before["rules"], after["rules"])


def merged_roles(diff: Diff) -> set[str]:
    """IDs of Roles and ClusterRoles that either scan found declared twice."""
    merged: set[str] = set()
    for report in (diff.base_coverage, diff.head_coverage):
        for gap in report.gaps if report else ():
            if gap.code != NODE_ID_COLLISION:
                continue
            kind, _, resource = gap.resource.partition(" ")
            if kind == "Role":
                # The namespace may follow an environment, and the gap does
                # not say where a name with a slash begins, so every reading
                # is taken. One too many leaves a comparison undecided. One
                # too few would let a widened role pass as narrowed.
                merged.update(
                    f"{ROLE_PREFIX}{resource[:index]}:{resource[index + 1 :]}"
                    for index, char in enumerate(resource)
                    if char == "/"
                )
            elif kind == "ClusterRole":
                merged.add(f"{CLUSTER_ROLE_PREFIX}{resource}")
    return merged


@dataclass(frozen=True)
class OpenPolicies:
    """The datastores whose policy lets everyone in, on each side.

    A setting of a bucket can take such a policy out of effect, so its
    statements alone do not say it. A datastore counts for the base where the
    policy is known to be in effect, and for the head where it may be, so that
    what is not known never hides an access that is new.
    """

    base: frozenset[str]
    # None without the head graph, where a policy that stays open is not seen.
    head: frozenset[str] | None


def open_policies(diff: Diff, head_edges: Iterable[Edge] | None) -> OpenPolicies:
    def public(edges: Iterable[Edge]) -> List[Edge]:
        return [edge for edge in edges if edge.from_node == PUBLIC_ENDPOINT]

    in_head = public(diff.added_edges if head_edges is None else head_edges)
    added = {edge_key(edge) for edge in public(diff.added_edges)}
    in_base = [edge for edge in in_head if edge_key(edge) not in added]
    in_base.extend(public(diff.removed_edges))
    return OpenPolicies(
        frozenset(
            edge.to_node
            for edge in in_base
            if edge.exposure is not None and edge.exposure.basis == OPEN_POLICY_BASIS
        ),
        None if head_edges is None else frozenset(edge.to_node for edge in in_head),
    )


def policy_grant_changes(
    previous: Node | None, node: Node, opened: OpenPolicies | None = None
) -> Tuple[int, int] | None:
    """Grants a modified IAM role or policy gains and loses, when both are known.

    The statements are those of the trust policy for a role and of the policy
    document otherwise. opened says for the policy of a datastore whether what
    it allows everyone is in effect. A node that either scan built from more than one
    declaration holds the document of the first only. See
    merged_iam_declarations for the case that its evidence does not show.
    node_grant_changes decides which nodes this is asked about.
    """
    if previous is None:
        return None
    before = previous.metadata or {}
    after = node.metadata or {}
    if "policy_statements" not in before or "policy_statements" not in after:
        return None
    if len(previous.evidence) > 1 or len(node.evidence) > 1:
        return None
    old, new = before["policy_statements"], after["policy_statements"]
    if opened is not None:
        if node.id not in opened.base:
            old = without_everyone(old, conditional=True)
        if opened.head is not None and node.id not in opened.head:
            new = without_everyone(new, conditional=False)
    return policy_changes(old, new)


def merged_iam_declarations(diff: Diff) -> bool:
    """Whether either scan found an IAM resource declared more than once.

    The gap names the resource address and not the node, and an inline policy
    node carries no evidence, so one merged declaration stops the comparison
    of every IAM node.
    """
    return any(
        gap.code == TERRAFORM_COLLISION and gap.resource.startswith("aws_iam_")
        for report in (diff.base_coverage, diff.head_coverage)
        for gap in (report.gaps if report else ())
    )


def node_grant_changes(
    previous: Node | None,
    node: Node,
    merged: set[str],
    iam_merged: bool,
    opened: OpenPolicies,
) -> Tuple[Tuple[int, int] | None, frozenset[str]]:
    """Grant counts of a modified node, and the changed parts they explain."""
    if node.type == NodeType.DATASTORE:
        # The policy of a bucket or a table, which is on its own node.
        return policy_grant_changes(previous, node, opened), POLICY_PARTS
    if node.id.startswith(IAM_NODE_PREFIXES):
        changes = None if iam_merged else policy_grant_changes(previous, node)
        return changes, POLICY_PARTS
    changes = None if node.id in merged else role_grant_changes(previous, node)
    return changes, ROLE_PARTS


def _resource_policy_differs(previous: Node | None, node: Node) -> bool:
    """Whether a change adds, edits or removes the policy on a datastore.

    One that is removed can hold a Deny, and what it took away is then open.
    """
    before, after = (
        (
            [(item.metadata or {}).get(part) for part in sorted(POLICY_PARTS)]
            if item
            else [None] * len(POLICY_PARTS)
        )
        for item in (previous, node)
    )
    return before != after


def trust_widened(previous: Node | None, node: Node, not_widened: bool) -> bool:
    """Whether a change may let more use a role, or let the role do more.

    not_widened says that the statements of the trust policy are known to let
    in nobody new. A permissions boundary takes away from what the policies of
    a role allow, so that one that goes or is another one can open them, and
    one that is new cannot.
    """
    if previous is None or not node.id.startswith(ROLE_NODE_PREFIX):
        return False
    return _boundary_goes(previous, node) or (
        not not_widened and _document_differs(previous, node)
    )


def _document_differs(previous: Node, node: Node) -> bool:
    before, after = previous.metadata or {}, node.metadata or {}
    return any(before.get(part) != after.get(part) for part in POLICY_PARTS)


def _boundary_goes(previous: Node, node: Node) -> bool:
    """Whether the permissions boundary of a role goes or is another one.

    The policy is compared where both sides know it. The argument can differ
    for the same policy, as an ARN and a reference do.
    """
    before, after = previous.metadata or {}, node.metadata or {}
    policy, limit = before.get(BOUNDARY_POLICY), before.get(PERMISSIONS_BOUNDARY)
    if policy is not None and after.get(BOUNDARY_POLICY) is not None:
        return after[BOUNDARY_POLICY] != policy
    if limit is None:
        return policy is not None
    return after.get(PERMISSIONS_BOUNDARY) != limit


def limited_roles(
    base: Dict[str, Node], head: Dict[str, Node], reach: Reach
) -> Dict[str, List[str]]:
    """The roles with a privilege flag that each policy limits on both sides,
    as their permissions boundary."""
    found: Dict[str, List[str]] = {}
    for node_id, node in head.items():
        policy = (node.metadata or {}).get(BOUNDARY_POLICY)
        previous = base.get(node_id)
        if (
            isinstance(policy, str)
            and previous is not None
            and reach.identities.get(node_id)
            and not _boundary_goes(previous, node)
            # One that had no boundary is limited from now on.
            and _has_boundary(previous)
        ):
            found.setdefault(policy, []).append(node_id)
    return {policy: sorted(roles) for policy, roles in found.items()}


def _has_boundary(role: Node) -> bool:
    metadata = role.metadata or {}
    return any(
        metadata.get(part) is not None
        for part in (PERMISSIONS_BOUNDARY, BOUNDARY_POLICY)
    )


def held_privileges(reach: Reach | None, holders: Iterable[str]) -> List[str]:
    """The signals for identities that hold a privilege flag, or nothing."""
    held = (
        set().union(*(reach.identities.get(item, ()) for item in holders))
        if reach
        else set()
    )
    signals: List[str] = ["privileged_identity"]
    signals.extend(f"identity_privilege={flag}" for flag in sorted(held))
    return signals if held else []


def removed_denial_finding(
    record: Dict[str, Any], score: int, signals: List[str], lost: Lost, reach: Reach
) -> Dict[str, Any]:
    """The finding for a policy with a Deny that a role no longer has."""
    signals = [*signals, "denial_removed"]
    if privileged := held_privileges(reach, lost.holders):
        score += PRIVILEGE_SCORE
        signals.extend(privileged)
    return {
        "change": "removed",
        **record,
        "score": score,
        "severity": severity_from_score(score),
        "signals": signals,
        "reason": lost_reason(
            "removed" if record["kind"] == "node" else "detached", lost
        ),
    }


def _grant_counts(changes: Tuple[int, int]) -> List[str]:
    return [
        f"{count} {'grant' if count == 1 else 'grants'} {direction}"
        for count, direction in zip(changes, ("added", "removed"))
        if count
    ] or ["grants unchanged"]


def score_node(
    node: Node,
    exposure_states: set[ExposureState] | None = None,
    previous: Node | None = None,
    removed: RemovedIsolation | None = None,
    grants: Tuple[int, int] | None = None,
    grant_parts: frozenset[str] = ROLE_PARTS,
    reach: Reach | None = None,
    previous_reach: Reach | None = None,
    lost_denial: Lost | None = None,
    services: frozenset[str] = frozenset(),
    limited: Iterable[str] = (),
) -> Tuple[int, List[str]]:
    """Score the head state of a node that is new or, with previous, modified.

    A modified node scores like a new one, so editing a resource cannot pass
    a gate that adding it would not. The signals say what the change did. The
    one exception is a role or policy whose change is known to add no grant:
    grants holds the counts of grants it gains and loses, and grant_parts the
    changed parts those counts explain, both from node_grant_changes. reach
    and previous_reach are what graph_reach read from the graph of each side.
    lost_denial says for a policy which roles are no longer denied what it denied,
    and services holds those of the datastores that it reaches on both sides.
    limited holds the privileged roles whose permissions boundary it is.
    """
    score = 1
    signals: List[str] = [f"node_type={node.type.value}"]
    state = "new" if previous is None else "modified"

    if is_gateway(node):
        # What a client reaches through it is on the relationships of its
        # routes. The node says who can add one.
        score = 3
        signals.append(f"{state}_endpoint")
        further, more = reached_by_more(previous, node), takes_from_more(previous, node)
        if further:
            signals.append("gateway_exposure_widened")
        if more:
            signals.append("gateway_namespaces_widened")
        if (further or more) and is_public(node):
            score += 3
            signals.append("public_endpoint")
        elif previous is not None and not further and not more:
            score = NOT_WIDENED_SCORE
            signals.append("access_not_widened")
    elif node.type == NodeType.ENDPOINT:
        score = 3
        signals.append(f"{state}_endpoint")
        public_endpoint = (
            ExposureState.PUBLIC in exposure_states
            if exposure_states
            else node.id in PUBLIC_NODES
        )
        if public_endpoint:
            score += 3
            signals.append("public_endpoint")
    elif node.type == NodeType.IDENTITY:
        score = 4
        signals.append(f"{state}_identity")
    elif node.id.startswith(NAMESPACE_PREFIX):
        # A namespace grants nothing itself. It decides what its pods can ask.
        signals.append(f"{state}_boundary")
        if lowered := pod_security_score(previous, node):
            score += lowered
            signals.append("pod_security_lowered")
    elif is_unevaluated(node):
        signals.append(f"{state}_boundary")
        if previous is not None:
            score = CHANGED_SCORE
            signals.append("unevaluated_policy_changed")
    elif node.type == NodeType.BOUNDARY:
        # What a change of a network policy admits is scored below.
        policy = previous is not None and node.id.startswith(NETWORK_POLICY_PREFIXES)
        score = NOT_WIDENED_SCORE if policy else 3
        signals.append(f"{state}_boundary")
    elif node.type == NodeType.DATASTORE and _resource_policy_differs(previous, node):
        # As much in all as the node of an IAM policy that is new or modified.
        score += RESOURCE_POLICY_SCORE
        signals.append("resource_policy")

    gained: List[str] = []
    if node.type in (NodeType.BOUNDARY, NodeType.IDENTITY):
        privileges = node_privileges(node.id, node, reach)
        if privileges:
            score += PRIVILEGE_SCORE
            signals.extend(f"privilege={flag}" for flag in privileges)
        if starts_workloads(node):
            signals.append("starts_workloads")
        if policy_not_in_scan(node):
            signals.append("policy_not_in_scan")
        if reach and reach.aggregated.get(node.id):
            signals.append("aggregated_privilege")
        if previous is not None:
            held = node_privileges(previous.id, previous, previous_reach)
            gained = [flag for flag in privileges if flag not in held]
            signals.extend(f"privilege_added={flag}" for flag in gained)
            # The grant of a new binding carries this. A role that everyone
            # already holds has no new grant when its rules change.
            if reach and node.id in reach.everyone:
                score += BROAD_SUBJECT_SCORE
                signals.append("broad_subject")

    if node.type in (NodeType.WORKLOAD, NodeType.DATASTORE):
        added_score, reached = gained_host_access(previous, node)
        score += added_score
        signals.extend(f"host_access_added={item}" for item in reached)

    for direction, _ in lost_isolation(previous, node):
        score += ISOLATION_LOSS_SCORE[direction]
        signals.append(f"network_isolation_removed={direction}")

    for direction, before, after in lost_cluster_deny(previous, node):
        if before == "all_pods":
            score += CLUSTER_DENY_STEP_SCORE[direction]
            signals.append(f"cluster_network_deny_reduced={direction}")
        if after not in CLUSTER_DENY_RANK:
            score += CLUSTER_DENY_STEP_SCORE[direction]
            signals.append(f"cluster_network_deny_removed={direction}")

    for direction in widened_peers(previous, node):
        score += CLUSTER_DENY_STEP_SCORE[direction]
        signals.append(f"network_peers_widened={direction}")

    for direction in narrowed_cluster_deny(previous, node):
        score += CLUSTER_DENY_STEP_SCORE[direction]
        signals.append(f"cluster_network_deny_narrowed={direction}")

    for signal, added_score in policy_rewritten(previous, node):
        score += added_score
        signals.append(signal)

    if previous is None:
        for direction, _ in removed.unreplaced(node)[0] if removed else ():
            score += ISOLATION_LOSS_SCORE[direction]
            signals.append(f"network_isolation_not_replaced={direction}")
    else:
        parts = changed_parts(previous, node)
        signals.extend(f"changed={part}" for part in parts)
        if grants is not None:
            added, lost = grants
            if added:
                signals.append(f"grants_added={added}")
            if lost:
                signals.append(f"grants_removed={lost}")
            # The privilege flags are a second reading of the same rules, and
            # both have to agree before the head score is set aside.
            if not added and not gained and parts and set(parts) <= grant_parts:
                score = NOT_WIDENED_SCORE
                signals.append("access_not_widened")
        holders: Iterable[str] = lost_denial.holders if lost_denial else ()
        not_widened = grants is not None and not (added or gained)
        if trust_widened(previous, node, not_widened):
            holders = [node.id]
        opens = bool(limited) and not not_widened and _document_differs(previous, node)
        if opens:
            holders = [*holders, *limited]
            signals.append("permissions_boundary_widened")
        if lost_denial is not None:
            signals.append("denial_removed")
        if privileged := held_privileges(reach, holders):
            score += PRIVILEGE_SCORE
            signals.extend(privileged)
        if opens:
            score = max(score, OPENED_BOUNDARY_SCORE)
        if datastore_access_widened(previous, node, services):
            score += DATASTORE_ACCESS_SCORE
            signals.append("datastore_access_widened")
        if previous.type == NodeType.DATASTORE != node.type:
            score += DATASTORE_RETYPED_SCORE
            signals.append("datastore_retyped")

    return min(score, 10), signals


# An input that is no longer read while a file appears under an excluded path
# may be a resource that a change moved out of sight. An excluded file is not
# read, so a moved manifest cannot be told from a new template: the score
# shows the change to a reviewer and stays below the scores that say what a
# resource does.
EXCLUDED_INPUTS_SCORE = 5
EXCLUDED_INPUTS_ID = "scan:excluded_inputs"


def _counted(count: int, one: str, several: str) -> str:
    return f"{count} {one if count == 1 else several}"


def excluded_inputs_finding(
    diff: Diff, reviewed: Iterable[str] = ()
) -> Dict[str, Any] | None:
    """The finding for inputs that left the scan while files appeared under
    an excluded path, when both happened and both scans say what they
    excluded. reviewed names files that a policy accepts there."""
    removed = removed_inputs(diff.base_coverage, diff.head_coverage)
    accepted = set(reviewed)
    added = [
        name
        for name in new_excluded_inputs(diff.base_coverage, diff.head_coverage)
        if name not in accepted
    ]
    if not removed or not added:
        return None
    signals: List[str] = []
    signals.append(f"inputs_removed={len(removed)}")
    signals.append(f"excluded_inputs_added={len(added)}")
    return {
        "kind": "inputs",
        "change": "excluded",
        "id": EXCLUDED_INPUTS_ID,
        "score": EXCLUDED_INPUTS_SCORE,
        "severity": severity_from_score(EXCLUDED_INPUTS_SCORE),
        "signals": signals,
        "reason": (
            _counted(len(removed), "input is", "inputs are")
            + f" no longer read ({listed(removed)}) and "
            + _counted(len(added), "file is", "files are")
            + f" new under an excluded path ({listed(added)})"
        ),
        "removed_inputs": list(removed),
        "excluded_inputs": added,
    }


# Something that is not evaluated is different. It can be an ordinary edit or a
# grant of everything, so the score puts it in front of a reviewer.
CHANGED_GAPS_SCORE = 4
CHANGED_GAPS_ID = "scan:changed_gaps"


def changed_gaps_finding(
    diff: Diff, reviewed: Iterable[Tuple[str, str, str]] = ()
) -> Dict[str, Any] | None:
    """The finding for changes behind coverage gaps that both scans have.
    There is one for all of them, so that a directory full of gaps does not
    add up. reviewed names gaps that a policy accepts."""
    accepted = set(reviewed)
    changed = [
        gap
        for gap in changed_gaps(diff.base_coverage, diff.head_coverage)
        if gap.key not in accepted
    ]
    if not changed:
        return None
    signals: List[str] = [f"changed_gaps={len(changed)}"]
    return {
        "kind": "coverage",
        "change": "modified",
        "id": CHANGED_GAPS_ID,
        "score": CHANGED_GAPS_SCORE,
        "severity": severity_from_score(CHANGED_GAPS_SCORE),
        "signals": signals,
        "reason": (
            _counted(len(changed), "part", "parts")
            + " of the input that the scan does not evaluate changed: "
            + listed([gap.place for gap in changed])
        ),
        "gaps": [gap_record(gap) for gap in changed],
    }


def gap_record(gap: CoverageGap) -> Dict[str, str]:
    return {"code": gap.code, "file": gap.file, "resource": gap.resource}


def _network_change_reason(widened: List[str], narrowed: List[str]) -> str:
    parts = []
    if widened:
        parts.append(
            "Network policy peers widened: "
            + ", ".join(
                f"{direction} admits pods that the base did not show as admitted"
                for direction in widened
            )
        )
    if narrowed:
        parts.append(
            "Cluster-wide network deny changed: "
            + ", ".join(
                f"{direction} is not shown to deny what the base denied"
                for direction in narrowed
            )
        )
    return "; ".join(parts)


def _empty_summary() -> Dict[str, Any]:
    return {
        "total_score": 0,
        "max_severity": "low",
        "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "added_findings": 0,
    }


def assess_diff_risk(diff: Diff, head_graph: BoundaryGraph = None) -> Dict[str, Any]:
    node_lookup: Dict[str, Node] = {}
    if head_graph:
        node_lookup.update({node.id: node for node in head_graph.nodes})
    node_lookup.update({node.id: node for node in diff.added_nodes})

    # Without the head graph only the change itself is known, so a grant or
    # an aggregated part that the change does not touch is not seen.
    head_edges = head_graph.edges if head_graph else diff.added_edges
    exposure_by_node: dict[str, set[ExposureState]] = {}
    for edge in head_edges:
        if edge.exposure is not None:
            exposure_by_node.setdefault(edge.from_node, set()).add(edge.exposure.state)

    previous_nodes = {node.id: node for node in diff.removed_nodes}
    added_ids = {node.id for node in diff.added_nodes}
    reach = graph_reach(node_lookup, head_edges)
    boundaries = datastore_boundaries(node_lookup, head_edges)
    # The base graph is the head graph with the change undone.
    base_nodes = {
        node_id: node
        for node_id, node in node_lookup.items()
        if node_id not in added_ids
    }
    base_nodes.update(previous_nodes)
    previous_reach = Reach(aggregated_flags(base_nodes, _own_privileges))
    removed_only = [node for node in diff.removed_nodes if node.id not in added_ids]
    removed_isolation = RemovedIsolation(removed_only)
    gone = {node.id for node in removed_only}
    added_edges = {edge_key(edge) for edge in diff.added_edges}
    kept = [edge for edge in head_edges if edge_key(edge) not in added_edges]
    denials = RemovedDenials(
        base_nodes, node_lookup, gone, [*kept, *diff.removed_edges], head_edges
    )
    services = reached_services(kept)
    limits = limited_roles(base_nodes, node_lookup, reach)
    merged = merged_roles(diff)
    iam_merged = merged_iam_declarations(diff)
    opened = open_policies(diff, head_graph.edges if head_graph else None)
    findings: List[Dict[str, Any]] = []

    # A relationship is modified when exactly one relationship of its type
    # between the same nodes is on each side. Anything else cannot be paired.
    def pair(edge: Edge) -> Tuple[str, str, EdgeType]:
        return edge.from_node, edge.to_node, edge.type

    removed_pairs = Counter(map(pair, diff.removed_edges))
    added_pairs = Counter(map(pair, diff.added_edges))

    # The score of each node of the change, with the grants that it gains
    # and loses. A relationship is scored with what is known of its policy.
    scored_nodes: Dict[str, Tuple[Tuple[int, int] | None, int, List[str]]] = {}
    for node in diff.added_nodes:
        previous = previous_nodes.get(node.id)
        lost_denial = denials.of_change(previous, node) if previous else None
        grants, grant_parts = node_grant_changes(
            previous, node, merged, iam_merged, opened
        )
        scored_nodes[node.id] = grants, *score_node(
            node,
            exposure_by_node.get(node.id),
            previous,
            removed_isolation,
            grants,
            grant_parts,
            reach,
            previous_reach,
            lost_denial,
            services.get(node.id, frozenset()),
            limits.get(node.id, ()),
        )

    def already_granted(edge: Edge) -> bool:
        """Whether the base document allowed what a new grant relationship
        shows.

        A policy that names a bucket where it named every bucket is related
        to a node that the base had nothing to relate to. The comparison of
        the statements says that no grant was added, so the relationship is
        new to the graph and the access is not. A datastore that the change
        declares is new to the reach of the policy either way, and keeps its
        score, so that editing a policy cannot lower the score of a bucket
        that the same change adds.
        """
        if edge.type not in (EdgeType.READS, EdgeType.WRITES):
            return False
        source = node_lookup.get(edge.from_node)
        if source is not None and source.type == NodeType.IDENTITY:
            # The policy is that of the datastore itself, and a principal
            # that it names had the access before, as part of everyone.
            return (
                "access_not_widened" in scored_nodes.get(edge.to_node, (None, 0, []))[2]
            )
        signals = scored_nodes.get(edge.from_node, (None, 0, []))[2]
        if "access_not_widened" not in signals:
            return False
        target = node_lookup.get(edge.to_node)
        declared_by_change = edge.to_node in added_ids and bool(
            target and target.evidence
        )
        return not declared_by_change

    # How widely each backend of a Service was reached before the change.
    reached_before: Dict[str, int] = {}
    for edge in (*kept, *diff.removed_edges):
        if edge.reason == SERVICE_BACKEND:
            reached_before[edge.to_node] = max(
                _openness(edge), reached_before.get(edge.to_node, 0)
            )

    def reached_already(edge: Edge) -> bool:
        """Whether a Service reached the same pods from as far away before,
        as one that is renamed did."""
        return edge.reason == SERVICE_BACKEND and _openness(edge) <= (
            reached_before.get(edge.to_node, -1)
        )

    narrowed = narrowed_edges(diff)
    removed_by_pair = {pair(edge): edge for edge in diff.removed_edges}
    for edge in diff.added_edges:
        score, signals = score_edge(
            edge, node_lookup, reach, previous_nodes, boundaries
        )
        subject = (
            edge.to_node if edge.network_rule is NetworkRule.INGRESS else edge.from_node
        )
        if (
            edge_key(edge) in narrowed
            or already_granted(edge)
            or reached_already(edge)
            or admitted_before(
                edge, previous_nodes.get(subject), node_lookup.get(subject)
            )
        ):
            score, signals = NOT_WIDENED_SCORE, [signals[0], "access_not_widened"]
        modified = removed_pairs[pair(edge)] == added_pairs[pair(edge)] == 1
        if modified:
            held, holds = removed_by_pair[pair(edge)].restrictions, edge.restrictions
            if gained := set(holds) - set(held):
                signals.append(f"restrictions_added={len(gained)}")
            if lost := set(held) - set(holds):
                signals.append(f"restrictions_removed={len(lost)}")
        findings.append(
            {
                "kind": "edge",
                "change": "modified" if modified else "added",
                "id": f"{edge.from_node}->{edge.to_node}:{edge.type.value}",
                "from_node": edge.from_node,
                "to_node": edge.to_node,
                "edge_type": edge.type.value,
                "score": score,
                "severity": severity_from_score(score),
                "signals": signals,
                "reason": edge.reason,
            }
        )
        if edge.exposure is not None:
            findings[-1]["exposure"] = asdict(edge.exposure)
        if edge.to_boundary is not None:
            findings[-1]["to_boundary"] = edge.to_boundary

    for node in diff.added_nodes:
        previous = previous_nodes.get(node.id)
        if previous is None and is_unevaluated(node):
            # What it opens is a coverage gap, and on a workload that it can
            # reach. Its own node is there to show that it changes or goes.
            continue
        grants, score, signals = scored_nodes[node.id]
        lost = lost_isolation(previous, node)
        unreplaced, isolated = (
            removed_isolation.unreplaced(node) if previous is None else ([], "")
        )
        if lost:
            reason = "NetworkPolicy isolation removed: " + ", ".join(
                f"{direction} is now {state}" for direction, state in lost
            )
        elif lost_cluster_deny(previous, node):
            reason = "Cluster-wide network deny reduced: " + ", ".join(
                f"{direction} was {before} and is now {after}"
                for direction, before, after in lost_cluster_deny(previous, node)
            )
        elif widened_peers(previous, node) or narrowed_cluster_deny(previous, node):
            reason = _network_change_reason(
                widened_peers(previous, node), narrowed_cluster_deny(previous, node)
            )
        elif policy_rewritten(previous, node):
            reason = "network policy changed: " + ", ".join(
                POLICY_CHANGES[signal] for signal, _ in policy_rewritten(previous, node)
            )
        elif unreplaced:
            reason = (
                "NetworkPolicy isolation not replaced: "
                + ", ".join(
                    f"{direction} is {state}" for direction, state in unreplaced
                )
                + f", removed {isolated} was isolated"
            )
        elif previous is not None and is_unevaluated(node):
            reason = changed_reason(node)
        elif previous is not None:
            parts = changed_parts(previous, node)
            reason = "node modified" + (
                f": {', '.join(parts)} changed" if parts else ""
            )
            if grants is not None:
                reason += ", " + ", ".join(_grant_counts(grants))
            if "denial_removed" in signals:
                reason += ", a Deny is gone"
            if "permissions_boundary_widened" in signals:
                reason += ", may let more through as the permissions boundary of "
                reason += listed(limits[node.id])
            if "datastore_access_widened" in signals:
                reason += ", access to a datastore that it reaches may be wider"
        else:
            reason = "new node introduced"
            if "policy_not_in_scan" in signals:
                reason += ", its statements are not in the scan"
        findings.append(
            {
                "kind": "node",
                "change": "added" if previous is None else "modified",
                "id": node.id,
                "node_type": node.type.value,
                "score": score,
                "severity": severity_from_score(score),
                "signals": signals,
                "reason": reason,
            }
        )

    for edge in diff.removed_edges:
        lost_denial = denials.of_attachment(edge)
        if lost_denial is not None:
            findings.append(
                removed_denial_finding(
                    {
                        "kind": "edge",
                        "id": f"{edge.from_node}->{edge.to_node}:{edge.type.value}",
                        "from_node": edge.from_node,
                        "to_node": edge.to_node,
                        "edge_type": edge.type.value,
                    },
                    EDGE_BASE_SCORE[edge.type],
                    [f"edge_type={edge.type.value}"],
                    lost_denial,
                    reach,
                )
            )

    for node in removed_only:
        lost_denial = denials.of_policy(node)
        if lost_denial is not None:
            findings.append(
                removed_denial_finding(
                    {"kind": "node", "id": node.id, "node_type": node.type.value},
                    REMOVED_POLICY_SCORE,
                    [f"node_type={node.type.value}"],
                    lost_denial,
                    reach,
                )
            )
        elif node.id.startswith(NETWORK_POLICY_PREFIXES):
            removal = removed_policy_finding(node, diff.added_nodes)
            if removal is not None:
                findings.append(removal)
        elif is_unevaluated(node):
            renamed = replacement(node, diff.added_nodes)
            score = REMOVED_SCORE if renamed is None else KEPT_SCORE
            signals: List[str] = [f"node_type={node.type.value}"]
            if renamed is None:
                signals.append("unevaluated_policy_removed")
            else:
                signals.append("unevaluated_policy_replaced")
            findings.append(
                {
                    "kind": "node",
                    "change": "removed",
                    "id": node.id,
                    "node_type": node.type.value,
                    "score": score,
                    "severity": severity_from_score(score),
                    "signals": signals,
                    "reason": removed_reason(node, renamed),
                }
            )

    inputs = excluded_inputs_finding(diff)
    if inputs is not None:
        findings.append(inputs)
    unevaluated = changed_gaps_finding(diff)
    if unevaluated is not None:
        findings.append(unevaluated)

    findings.sort(key=lambda item: item["score"], reverse=True)

    summary = _empty_summary()
    if findings:
        summary["total_score"] = sum(item["score"] for item in findings)
        summary["added_findings"] = len(findings)

        max_rank = 1
        for item in findings:
            sev = item["severity"]
            summary["counts"][sev] = summary["counts"].get(sev, 0) + 1
            if SEVERITY_RANK[sev] > max_rank:
                max_rank = SEVERITY_RANK[sev]

        for severity, rank in SEVERITY_RANK.items():
            if rank == max_rank:
                summary["max_severity"] = severity
                break

    return {"summary": summary, "findings": findings}


def compare_severity(left: str, right: str) -> int:
    return SEVERITY_RANK.get(left.lower(), 0) - SEVERITY_RANK.get(right.lower(), 0)
