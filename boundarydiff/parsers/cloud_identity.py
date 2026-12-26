"""The cloud identity that an annotation gives a Kubernetes service account.

On EKS, GKE and AKS the pods of a service account act as a cloud identity
when the service account carries an annotation that names one. The identity
is a node of its own, known by the name in the annotation. An IAM role is the
Terraform role of that name where the scan declares exactly one.

Only the annotation is read. Whether the cloud side trusts the service
account (the trust policy of a role, an IAM binding, a federated credential)
is not checked, so a relationship can be reported that does not work.
"""

import re
from dataclasses import dataclass, replace
from typing import Any

from boundarydiff.model.boundary import BoundaryGraph
from boundarydiff.model.coverage import CoverageGap
from boundarydiff.model.environment import (
    AZURE_IDENTITY_PREFIX,
    GOOGLE_ACCOUNT_PREFIX,
    IAM_ROLE_PREFIX,
)

SERVICE_ACCOUNT_PREFIX = "identity:sa:"
UNRESOLVED = "k8s.service_account_identity_unresolved"
AMBIGUOUS = "k8s.service_account_role_ambiguous"
ROLE_ANNOTATION = "eks.amazonaws.com/role-arn"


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
        re.compile(r"([a-z0-9][a-z0-9-]*@[a-z0-9][a-z0-9.-]*\.gserviceaccount\.com)"),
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


def match_declared_roles(
    kubernetes: BoundaryGraph, terraform: BoundaryGraph
) -> BoundaryGraph:
    """Point the annotated roles of a Kubernetes scan at the Terraform roles.

    An annotation knows a role by its name, and a Terraform role node is
    named by its resource. A role that exactly one declared role carries as
    its literal name is that role. A name that several carry could be any of
    them, which the ARN does not settle, so the role stays known by name and
    each service account that names it is a coverage gap.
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
    coverage = kubernetes.coverage
    if coverage is not None:
        coverage = replace(coverage, gaps=tuple(sorted({*coverage.gaps, *gaps})))
    return replace(
        kubernetes,
        nodes=[node for node in kubernetes.nodes if node.id not in replaced],
        edges=[
            replace(edge, to_node=replaced.get(edge.to_node, edge.to_node))
            for edge in kubernetes.edges
        ],
        coverage=coverage,
    )
