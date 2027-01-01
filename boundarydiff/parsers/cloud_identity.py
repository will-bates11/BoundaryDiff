"""The cloud identity that an annotation gives a Kubernetes service account.

On EKS, GKE and AKS the pods of a service account act as a cloud identity
when the service account carries an annotation that names one. The identity
is a node of its own, known by the name in the annotation. An IAM role is the
Terraform role of that name where the scan declares exactly one.

The annotation asks for the identity, and the cloud side decides. The trust
policy of a role that the scan declares is compared with the service account.
So are the IAM bindings of a Google service account and the federated
credentials of an Azure identity. An identity that the scan holds none of keeps
the relationship, which can then be reported and not work.

An aws_eks_pod_identity_association gives a service account a role without an
annotation. Terraform declares it, so its relationship is in the Terraform
scan, from a service account known by its namespace and name.
"""

import re
from dataclasses import dataclass, replace
from typing import Any

from boundarydiff.model.boundary import BoundaryGraph, Edge
from boundarydiff.model.coverage import CoverageGap, ScanCoverage
from boundarydiff.model.environment import (
    AZURE_IDENTITY_PREFIX,
    GOOGLE_ACCOUNT_PREFIX,
    IAM_ROLE_PREFIX,
    split_environment,
)
from boundarydiff.parsers.google_projects import (
    PROJECT_ROLE_PREFIX,
    PROJECT_ROLE_REASON,
)
from boundarydiff.parsers.identity_bindings import GOOGLE_EMAIL, Binding, lets_in
from boundarydiff.parsers.web_identity import trusts

SERVICE_ACCOUNT_PREFIX = "identity:sa:"
UNRESOLVED = "k8s.service_account_identity_unresolved"
AMBIGUOUS = "k8s.service_account_role_ambiguous"
UNMODELED = "terraform.resource_type_unmodeled"
UNREADABLE = "k8s.service_account_trust_unresolved"
ASSOCIATION_UNRESOLVED = "terraform.service_account_unresolved"
ASSOCIATION_AMBIGUOUS = "terraform.service_account_ambiguous"
ROLE_ANNOTATION = "eks.amazonaws.com/role-arn"
ASSOCIATION = "aws_eks_pod_identity_association"
ASSOCIATION_REASON = "EKS Pod Identity association"
# An add-on creates its service accounts itself. The namespace is that of the
# add-on, which Terraform need not name, so the add-on stands for them.
ADDON = "aws_eks_addon"
ADDON_PREFIX = "workload:eks_addon:"
ADDON_ROLE = "service_account_role_arn"
ADDON_REASON = "EKS add-on assumes IAM role"
ADDON_BLOCK = "pod_identity_association"
# What a cluster accepts as the name of a namespace and of a service account.
LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
NAMESPACE = re.compile(LABEL)
ACCOUNT_NAME = re.compile(rf"{LABEL}(?:\.{LABEL})*")
# What the scan writes for a namespace that a manifest leaves out.
DEFAULT_NAMESPACE = "default"


@dataclass(frozen=True)
class Annotation:
    key: str
    prefix: str
    # Matches a value that names an identity. Its group is the name.
    names: re.Pattern
    # Whether the name is the same identity in any case.
    folds: bool = False


ANNOTATIONS = (
    # The account is often filled in when the manifests are applied, so only
    # the role has to be written out. A role is named by what follows its
    # path.
    Annotation(
        ROLE_ANNOTATION,
        IAM_ROLE_PREFIX,
        re.compile(
            r"arn:[a-z-]+:iam::[^:\s]*:role/(?:[^/\s]+/)*([A-Za-z0-9_+=,.@-]{1,64})"
        ),
    ),
    Annotation(
        "iam.gke.io/gcp-service-account",
        GOOGLE_ACCOUNT_PREFIX,
        re.compile(rf"({GOOGLE_EMAIL})"),
    ),
    Annotation(
        "azure.workload.identity/client-id",
        AZURE_IDENTITY_PREFIX,
        re.compile(r"([0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12})"),
        folds=True,
    ),
)


def named_identities(annotations: Any) -> tuple[list[tuple[str, str, str]], list[str]]:
    """What the annotations of a service account say about cloud identities.

    The first list holds the annotation, the node ID and the name of each
    identity that is named. The second holds the annotations that are set and
    name none, which leaves the identity of the pods unknown.
    """
    named: list[tuple[str, str, str]] = []
    unresolved: list[str] = []
    if not isinstance(annotations, dict):
        return named, unresolved
    for annotation in ANNOTATIONS:
        if annotation.key not in annotations:
            continue
        value = annotations[annotation.key]
        match = annotation.names.fullmatch(value) if isinstance(value, str) else None
        if match is None:
            unresolved.append(annotation.key)
            continue
        name = match.group(1).lower() if annotation.folds else match.group(1)
        named.append((annotation.key, annotation.prefix + name, name))
    return named, unresolved


def associated_account(namespace: Any, name: Any) -> str:
    """Node ID of the service account of an association, or "" for no name."""
    if (
        isinstance(namespace, str)
        and isinstance(name, str)
        and NAMESPACE.fullmatch(namespace)
        and ACCOUNT_NAME.fullmatch(name)
    ):
        return f"{SERVICE_ACCOUNT_PREFIX}{namespace}:{name}"
    return ""


def _account(node_id: str) -> tuple[str, str]:
    """The namespace and the name of a service account, by its node ID."""
    scoped = split_environment(node_id[len(SERVICE_ACCOUNT_PREFIX) :])[1]
    namespace, _, name = scoped.partition(":")
    return namespace, name


def _known(namespace: str) -> str | None:
    # A manifest without a namespace gets one when it is applied, so nothing
    # is said about an account that seems to be in this one.
    return None if namespace == DEFAULT_NAMESPACE else namespace


def _users(kubernetes: BoundaryGraph) -> dict[str, set[str]]:
    """The service accounts of each workload that mounts no token of its own."""
    users: dict[str, set[str]] = {}
    for edge in kubernetes.unmounted:
        users.setdefault(edge.from_node, set()).add(edge.to_node)
    return users


def match_declared_roles(
    kubernetes: BoundaryGraph, terraform: BoundaryGraph
) -> BoundaryGraph:
    """Point the annotated roles of a Kubernetes scan at the Terraform roles.

    An annotation knows a role by its name, and a Terraform role node is
    named by its resource. A role that exactly one declared role carries as
    its literal name is that role. A name that several carry could be any of
    them, which the ARN does not settle, so the role stays known by name and
    each service account that names it is a coverage gap.

    A declared role whose trust policy does not let the service account in is
    not related to it. The node of the service account records the role instead.
    A trust policy that cannot be read keeps the relationship, with a gap. The
    bindings of Google and Azure identities are treated the same way.
    """
    declared: dict[str, list[str]] = {}
    for node in terraform.nodes:
        name = (node.metadata or {}).get("role_name")
        if name is not None:
            declared.setdefault(name, []).append(node.id)
    # A node without evidence is one that the source names and does not
    # declare: for a role, by the name in an ARN.
    known_by_name = {node.id for node in terraform.nodes if not node.evidence}
    replaced: dict[str, str] = {}
    ambiguous: dict[str, int] = {}
    for node in kubernetes.nodes:
        if not node.id.startswith(IAM_ROLE_PREFIX):
            continue
        carriers = declared.get(node.name, [])
        if len(carriers) == 1:
            replaced[node.id] = carriers[0]
        elif carriers:
            ambiguous[node.id] = len(carriers)
        elif node.id in known_by_name:
            # Terraform names the same role by ARN. One node stands for it.
            replaced[node.id] = node.id
    gaps = [
        CoverageGap(
            AMBIGUOUS,
            item.file,
            item.resource_name or "",
            f"Annotation {ROLE_ANNOTATION} names the role "
            f"{edge.to_node[len(IAM_ROLE_PREFIX) :]}, and "
            f"{ambiguous[edge.to_node]} roles of the scan carry that name",
        )
        for edge in kubernetes.edges
        if edge.to_node in ambiguous
        and edge.from_node.startswith(SERVICE_ACCOUNT_PREFIX)
        for item in edge.evidence
    ]
    statements = {
        node.id: (node.metadata or {}).get("policy_statements")
        for node in terraform.nodes
    }
    # (service account, identity) that the identity does not let in.
    refused: set[tuple[str, str]] = set()
    for edge in kubernetes.edges:
        role_id = replaced.get(edge.to_node)
        if (
            role_id is None
            or role_id in known_by_name
            or not edge.from_node.startswith(SERVICE_ACCOUNT_PREFIX)
        ):
            continue
        namespace, name = _account(edge.from_node)
        trusted = trusts(statements[role_id], _known(namespace), name)
        if trusted is False:
            refused.add((edge.from_node, role_id))
        elif trusted is None:
            role_name = edge.to_node[len(IAM_ROLE_PREFIX) :]
            gaps.extend(
                CoverageGap(
                    UNREADABLE,
                    item.file,
                    item.resource_name or "",
                    f"Whether the trust policy of the role {role_name} allows "
                    f"the service account {namespace}/{name} cannot be read",
                )
                for item in edge.evidence
            )
    bindings: dict[str, list[Binding]] = {}
    for binding in terraform.bindings:
        bindings.setdefault(binding.identity, []).append(binding)
    for edge in kubernetes.edges:
        if not edge.to_node.startswith(
            (GOOGLE_ACCOUNT_PREFIX, AZURE_IDENTITY_PREFIX)
        ) or not edge.from_node.startswith(SERVICE_ACCOUNT_PREFIX):
            continue
        namespace, name = _account(edge.from_node)
        # Those of an identity that is not known can be of this one.
        own = [*bindings.get(edge.to_node, ()), *bindings.get("", ())]
        admitted = lets_in(own, edge.to_node, _known(namespace), name)
        if admitted is False:
            refused.add((edge.from_node, edge.to_node))
        elif admitted is None:
            gaps.extend(
                CoverageGap(
                    UNREADABLE,
                    item.file,
                    item.resource_name or "",
                    f"Whether {edge.to_node} lets the service account "
                    f"{namespace}/{name} in cannot be told from its bindings in "
                    "the scan",
                )
                for item in edge.evidence
            )
    users = _users(kubernetes)

    def works(edge: Edge) -> bool:
        accounts = users.get(edge.from_node, {edge.from_node})
        return not all((account, edge.to_node) in refused for account in accounts)

    untrusted: dict[str, list[str]] = {}
    for account, role_id in sorted(refused):
        untrusted.setdefault(account, []).append(role_id)
    related = [
        replace(
            edge,
            # A role that the aws-auth ConfigMap maps to a group.
            from_node=replaced.get(edge.from_node, edge.from_node),
            to_node=replaced.get(edge.to_node, edge.to_node),
        )
        for edge in kubernetes.edges
    ]
    return replace(
        kubernetes,
        nodes=[
            (
                replace(
                    node,
                    metadata={
                        **(node.metadata or {}),
                        "not_trusted_by": untrusted[node.id],
                    },
                )
                if node.id in untrusted
                else node
            )
            for node in kubernetes.nodes
            if node.id not in replaced
        ],
        edges=[edge for edge in related if works(edge)],
        coverage=_with_gaps(kubernetes, gaps),
    )


def settle_bindings(
    kubernetes: BoundaryGraph, terraform: BoundaryGraph
) -> BoundaryGraph:
    """The Terraform scan without the gaps of the bindings that the graph shows.

    A binding shows where each service account that it lets in is annotated
    with the identity, which gives the relationship. Any other one grants
    something that is in no relationship, and stays a coverage gap.
    """
    asking: dict[str, list[tuple[str | None, str]]] = {}
    for edge in kubernetes.edges:
        if edge.from_node.startswith(SERVICE_ACCOUNT_PREFIX):
            namespace, name = _account(edge.from_node)
            asking.setdefault(edge.to_node, []).append((_known(namespace), name))
    settled = set()
    # A resource with a for_each has a binding for each instance.
    partly = set()
    for binding in terraform.bindings:
        shown = binding.settled and all(
            any(
                item.is_account(*account)
                for account in asking.get(binding.identity, ())
            )
            for item in binding.admitted
        )
        (settled if shown else partly).add((binding.file, binding.resource))
    settled -= partly
    if not settled or terraform.coverage is None:
        return terraform
    return replace(
        terraform,
        coverage=replace(
            terraform.coverage,
            gaps=tuple(
                gap
                for gap in terraform.coverage.gaps
                if gap.code != UNMODELED or (gap.file, gap.resource) not in settled
            ),
            unmodeled_resources=terraform.coverage.unmodeled_resources - len(settled),
        ),
    )


def _with_gaps(graph: BoundaryGraph, gaps: list[CoverageGap]) -> ScanCoverage | None:
    if graph.coverage is None:
        return None
    return replace(graph.coverage, gaps=tuple(sorted({*graph.coverage.gaps, *gaps})))


def _noun(edge: Edge) -> str:
    """What does not say which environment the account is in."""
    if edge.to_node.startswith(PROJECT_ROLE_PREFIX):
        return "member of the Google project"
    return "cluster of the association"


def _held(edge: Edge) -> str:
    if edge.to_node.startswith(PROJECT_ROLE_PREFIX):
        return f"a {PROJECT_ROLE_REASON}"
    return f"an {ASSOCIATION_REASON}"


def match_associations(
    kubernetes: BoundaryGraph, terraform: BoundaryGraph
) -> tuple[BoundaryGraph, BoundaryGraph]:
    """Join the associations of a Terraform scan to the scanned accounts.

    An association names a cluster, and the scan does not know which of its
    environments that cluster is. The one environment that has the service
    account is meant. With several the account stays known by its name, and
    the association is a coverage gap. The same holds for a service account
    that a Google project gives a role.

    EKS mounts a token of its own for an association, and the metadata server
    of GKE gives one for Google Cloud, so they also reach the pods that do not
    mount the token of their service account.
    """
    holders: dict[tuple[str, str], set[str]] = {}
    for node_id in (
        *(node.id for node in kubernetes.nodes),
        *(edge.to_node for edge in kubernetes.unmounted),
    ):
        if node_id.startswith(SERVICE_ACCOUNT_PREFIX):
            holders.setdefault(_account(node_id), set()).add(node_id)
    pods: dict[str, list[Edge]] = {}
    for use in kubernetes.unmounted:
        pods.setdefault(use.to_node, []).append(use)
    gaps: list[CoverageGap] = []
    edges: list[Edge] = []
    added: list[Edge] = []
    for edge in terraform.edges:
        if not edge.from_node.startswith(SERVICE_ACCOUNT_PREFIX):
            edges.append(edge)
            continue
        namespace, name = _account(edge.from_node)
        found = holders.get((namespace, name), set())
        if len(found) == 1:
            edge = replace(edge, from_node=next(iter(found)))
        elif found:
            gaps.extend(
                CoverageGap(
                    ASSOCIATION_AMBIGUOUS,
                    item.file,
                    item.resource_name or "",
                    f"{len(found)} environments of the scan have the service "
                    f"account {namespace}/{name}, and the {_noun(edge)} does not "
                    "say which one is meant",
                )
                for item in edge.evidence
            )
        edges.append(edge)
        added.extend(
            replace(
                use,
                to_node=edge.to_node,
                type=edge.type,
                reason=f"{use.reason}, which has {_held(edge)}",
            )
            for use in pods.get(edge.from_node, ())
        )
    ends = {edge.from_node for edge in edges}
    scanned = {node.id for node in kubernetes.nodes}
    nodes = []
    for node in terraform.nodes:
        if node.id.startswith(SERVICE_ACCOUNT_PREFIX):
            found = holders.get(_account(node.id), set())
            if len(found) == 1:
                node = replace(node, id=next(iter(found)))
            if node.id in scanned or node.id not in ends:
                continue
        nodes.append(node)
    return (
        replace(kubernetes, edges=[*kubernetes.edges, *added]),
        replace(
            terraform, nodes=nodes, edges=edges, coverage=_with_gaps(terraform, gaps)
        ),
    )


def relate_cloud_identities(
    kubernetes: BoundaryGraph, terraform: BoundaryGraph
) -> list[BoundaryGraph]:
    """Both scans, with the service accounts and the roles of each joined."""
    # The trust policy that lets an annotated account in is another statement
    # than the one for an association, so the annotations are settled first.
    matched = match_declared_roles(kubernetes, terraform)
    settled = settle_bindings(kubernetes=matched, terraform=terraform)
    return list(match_associations(matched, settled))
