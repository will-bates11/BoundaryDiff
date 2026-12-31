"""What an IAM role was denied and no longer is.

Removing a policy takes access away, unless the policy denies something. A
Deny holds whatever the other policies of the role allow, so what it kept out
is open once it is gone: when its policy is deleted, when that is detached,
and when the statement is taken out of a policy that stays.

A Deny that another policy of the same role holds in the head is not gone. A
policy whose statements were not read may have held one. Artifacts are
untrusted input: what cannot be read counts as a Deny that is gone.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from boundarydiff.diff.iam_grants import denials_kept, holds_denial
from boundarydiff.model.boundary import Edge, EdgeType, Node
from boundarydiff.model.coverage import listed

IAM_POLICY_PREFIXES = ("boundary:iam_policy:", "boundary:iam_policy_inline:")
STATEMENTS = "policy_statements"
DIGEST = "policy_sha256"


@dataclass(frozen=True)
class Lost:
    """The roles that a policy with a Deny is gone for, in order. unread says
    that its statements were not read, so that it may have held none."""

    holders: tuple[str, ...]
    unread: bool


def _unread(policy: Node) -> bool:
    """Whether a policy has a document that the scan could not read. One that
    is only named, such as a policy of AWS, has no record of a document."""
    metadata = policy.metadata or {}
    return DIGEST in metadata and STATEMENTS not in metadata


def _may_deny(policy: Node) -> bool:
    metadata = policy.metadata or {}
    return _unread(policy) or (
        STATEMENTS in metadata and holds_denial(metadata[STATEMENTS])
    )


def _statements(policy: Node) -> Any:
    return (policy.metadata or {}).get(STATEMENTS)


def _attachments(edges: Iterable[Edge]) -> dict[str, dict[str, None]]:
    """The IAM policies that each role has, in order."""
    held: dict[str, dict[str, None]] = {}
    for edge in edges:
        if edge.type == EdgeType.CROSSES_BOUNDARY and edge.to_node.startswith(
            IAM_POLICY_PREFIXES
        ):
            held.setdefault(edge.from_node, {})[edge.to_node] = None
    return held


class RemovedDenials:
    """The policies of the base compared with those of the head, by role.

    base_nodes and head_nodes hold the nodes of each side as far as they are
    known, and gone the IDs that the head no longer has.
    """

    def __init__(
        self,
        base_nodes: Mapping[str, Node],
        head_nodes: Mapping[str, Node],
        gone: Iterable[str],
        base_edges: Iterable[Edge],
        head_edges: Iterable[Edge],
    ) -> None:
        self._base_nodes = base_nodes
        self._head_nodes = head_nodes
        self._gone = frozenset(gone)
        self._base = _attachments(base_edges)
        self._head = _attachments(head_edges)
        self._holders: dict[str, list[str]] = {}
        for role, policies in self._base.items():
            for policy in policies:
                self._holders.setdefault(policy, []).append(role)

    def _kept_for(self, role: str, policy: Node) -> bool:
        """Whether the policies that a role has now deny what one denied."""
        now = [
            self._head_nodes[held]
            for held in self._head.get(role, ())
            if held in self._head_nodes
        ]
        before = policy.metadata or {}
        if _unread(policy):
            return any(
                (item.metadata or {}).get(DIGEST) == before[DIGEST] for item in now
            )
        return denials_kept(before[STATEMENTS], map(_statements, now))

    def _left(self, policy: Node) -> list[str]:
        """The roles that had a policy and are still there."""
        had = self._holders.get(policy.id, ())
        return [role for role in had if role not in self._gone]

    def of_policy(self, policy: Node) -> Lost | None:
        """What is lost with a policy that is deleted."""
        if not policy.id.startswith(IAM_POLICY_PREFIXES) or not _may_deny(policy):
            return None
        lost = [role for role in self._left(policy) if not self._kept_for(role, policy)]
        if not lost and policy.id in self._holders:
            # It is denied to each still, or none is left that it was denied to.
            return None
        return Lost(tuple(lost), _unread(policy))

    def of_change(self, previous: Node, node: Node) -> Lost | None:
        """What is lost with statements that leave a policy that stays. One
        that could not be read in the base shows nothing that has left."""
        if (
            not node.id.startswith(IAM_POLICY_PREFIXES)
            or STATEMENTS not in (previous.metadata or {})
            or denials_kept(_statements(previous), [_statements(node)])
        ):
            return None
        lost = [
            role for role in self._left(previous) if not self._kept_for(role, previous)
        ]
        if not lost and node.id in self._holders:
            return None
        return Lost(tuple(lost), False)

    def of_attachment(self, edge: Edge) -> Lost | None:
        """What is lost with a relationship that the head does not have, for
        a policy and a role that both stay."""
        policy = self._base_nodes.get(edge.to_node)
        if (
            not edge.to_node.startswith(IAM_POLICY_PREFIXES)
            or policy is None
            or {edge.from_node, edge.to_node} & self._gone
            or not _may_deny(policy)
            or self._kept_for(edge.from_node, policy)
        ):
            return None
        return Lost((edge.from_node,), _unread(policy))


def lost_reason(verb: str, lost: Lost) -> str:
    who = listed(lost.holders)
    if lost.unread:
        return f"IAM policy {verb}: its statements were not read" + (
            f", and {who} had it" if who else ""
        )
    return f"IAM policy {verb}: it held a Deny" + (f" for {who}" if who else "")
