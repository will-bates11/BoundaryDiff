"""The roles that a Google project gives to Kubernetes service accounts.

With workload identity a service account of a cluster can be a member of an
IAM binding itself. Its pods then hold the role without a Google service
account and without an annotation, so the relationship is in the Terraform
scan, from a service account known by its namespace and name.

Any other member is a person, a group, or a service whose access is not
modeled, so a binding with one stays a coverage gap. A role that the scan
knows by name alone, which a custom role is, stays one as well.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from boundarydiff.model.boundary import Edge, EdgeType, Evidence, Node, NodeType
from boundarydiff.model.coverage import CoverageGap
from boundarydiff.parsers.identity_bindings import (
    TARGETS,
    Declared,
    Found,
    add_member,
)

PROJECT_ROLE_PREFIX = "boundary:google_project_role:"
PROJECT_ROLE_REASON = "Google project IAM role"
UNMODELED = "terraform.resource_type_unmodeled"
# No project has such an ID.
UNKNOWN_PROJECT = "(unknown)"
PROJECT = re.compile(r"(?:projects/)?([a-z][a-z0-9.:-]*[a-z0-9])")
ROLE = re.compile(
    r"(?:(?:projects|organizations)/[A-Za-z0-9.:_-]+/)?roles/[A-Za-z0-9_.]+"
)
PREDEFINED = "roles/"
# What a cluster accepts as the name of a namespace and of a service account.
LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
NAMESPACE = re.compile(LABEL)
ACCOUNT_NAME = re.compile(rf"{LABEL}(?:\.{LABEL})*")

# The predefined roles that lead to more than they say, by the flag that they
# carry. The README lists them.
ROLE_FLAGS = {
    "google_basic_role": ("roles/owner", "roles/editor"),
    # These let a member give itself another role of the project, or act as
    # any service account of it.
    "iam_escalation": (
        "roles/iam.securityAdmin",
        "roles/iam.serviceAccountAdmin",
        "roles/iam.serviceAccountKeyAdmin",
        "roles/iam.serviceAccountTokenCreator",
        "roles/iam.serviceAccountUser",
        "roles/iam.workloadIdentityUser",
        "roles/resourcemanager.projectIamAdmin",
    ),
    "iam_secrets": (
        "roles/secretmanager.admin",
        "roles/secretmanager.secretAccessor",
    ),
}
FLAG_OF = {role: flag for flag, roles in ROLE_FLAGS.items() for role in roles}


@dataclass
class ProjectRoles:
    """What the bindings of projects add to a scan."""

    nodes: list[Node]
    edges: list[Edge]
    # The file and the address of each resource that is shown in full.
    settled: frozenset[tuple[str, str]]


def project_roles(declared: Iterable[Declared]) -> ProjectRoles:
    """The service accounts that projects give roles to, and the roles."""
    nodes: dict[str, Node] = {}
    edges: list[Edge] = []
    settled = set()
    # A resource with a for_each is declared once for each instance.
    partly = set()
    for item in declared:
        if TARGETS[item.resource_type] != "project":
            continue
        project = _project(item.target)
        shown = project != UNKNOWN_PROJECT and item.roles is not None
        for given in item.roles or ():
            found = Found()
            for member in given.members if isinstance(given.members, list) else [None]:
                add_member(member, True, found)
            accounts = [
                (account.namespace, account.name)
                for account in found.admitted
                if account.namespace
                and account.name
                and NAMESPACE.fullmatch(account.namespace)
                and ACCOUNT_NAME.fullmatch(account.name)
            ]
            role = given.role
            if not isinstance(role, str) or not ROLE.fullmatch(role):
                shown = False
                continue
            shown = (
                shown
                and found.whole
                and len(accounts) == len(found.admitted)
                and role.startswith(PREDEFINED)
                and not given.conditional
            )
            target = f"{PROJECT_ROLE_PREFIX}{project}:{role}"
            for namespace, name in accounts:
                source = f"identity:sa:{namespace}:{name}"
                nodes.setdefault(source, Node(source, NodeType.IDENTITY, name))
                flag = FLAG_OF.get(role)
                nodes.setdefault(
                    target,
                    Node(
                        target,
                        NodeType.BOUNDARY,
                        role,
                        metadata={"privileges": [flag]} if flag else {},
                    ),
                )
                edges.append(
                    Edge(
                        source,
                        target,
                        EdgeType.CROSSES_BOUNDARY,
                        [Evidence(item.file, resource_name=item.label)],
                        reason=PROJECT_ROLE_REASON,
                    )
                )
        (settled if shown else partly).add((item.file, item.resource))
    return ProjectRoles(list(nodes.values()), edges, frozenset(settled - partly))


def _project(value: Any) -> str:
    match = PROJECT.fullmatch(value) if isinstance(value, str) else None
    return match.group(1) if match else UNKNOWN_PROJECT


def without_settled(
    gaps: Iterable[CoverageGap], settled: frozenset[tuple[str, str]]
) -> list[CoverageGap]:
    """The gaps of a scan but those of the bindings that it shows in full."""
    return [
        gap
        for gap in gaps
        if gap.code != UNMODELED or (gap.file, gap.resource) not in settled
    ]
