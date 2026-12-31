"""Changes of a policy that the scan records and does not evaluate.

Nothing says what such a policy did, so its removal counts as the loss of a
restriction and its change as a possible one.
"""

import re
from collections.abc import Iterable

from boundarydiff.model.boundary import Node
from boundarydiff.model.environment import split_environment

PREFIX = "boundary:unevaluated_policy:"
REMOVED_SCORE = 6
CHANGED_SCORE = 4
KEPT_SCORE = 1


def is_unevaluated(node: Node) -> bool:
    return node.id.startswith(PREFIX)


def _kind(node: Node) -> str:
    return re.split("[.:]", split_environment(node.id[len(PREFIX) :])[1])[0]


def changed_reason(node: Node) -> str:
    return (
        f"{_kind(node)} changed: the scan does not evaluate it, so whether it "
        "restricts less is unknown"
    )


def _stands_for(policy: Node, other: Node) -> bool:
    """Whether another node is the same policy under another name."""
    before, after = ((item.metadata or {}).get("digests") for item in (policy, other))
    return (
        other.id.rpartition(":")[0] == policy.id.rpartition(":")[0]
        and isinstance(before, list)
        and before == after
    )


def replacement(policy: Node, changed: Iterable[Node]) -> Node | None:
    """The node that a policy is under now, if it was only renamed. changed
    holds the new and the modified nodes of the head."""
    return next((node for node in changed if _stands_for(policy, node)), None)


def removed_reason(policy: Node, renamed: Node | None) -> str:
    if renamed is not None:
        return f"{_kind(policy)} renamed: {renamed.id} has the same content"
    return (
        f"{_kind(policy)} removed: the scan does not evaluate it, so what it "
        "restricted is unknown"
    )
