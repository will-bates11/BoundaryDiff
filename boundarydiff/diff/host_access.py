"""What a change gives a workload of its node, and what a namespace lets pods
ask for.

Artifacts are untrusted input. A record that is malformed counts as every
access on the head side and as none on the base side.
"""

from typing import Any

from boundarydiff.model.boundary import Node

NAMESPACE_PREFIX = "boundary:namespace:"
READ_ONLY = " read-only"
# Each gives the pod its node outright.
WHOLE_NODE = frozenset(
    {
        "capability ALL",
        "capability SYS_ADMIN",
        "capability SYS_MODULE",
        "hostPath /",
        "hostPath / read-only",
        "hostProcess",
        "privileged",
    }
)
UNREADABLE = "unreadable"
WHOLE_NODE_SCORE = 6
PART_OF_NODE_SCORE = 3


def _record(node: Node | None) -> list[str] | None:
    value: Any = ((node.metadata if node else None) or {}).get("host_access")
    if value is None:
        return []
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return value
    return None


def gained_host_access(previous: Node | None, node: Node) -> tuple[int, list[str]]:
    """What the pods of a node reach of their host that they did not before,
    and the score of it. Pods that hold the host already gain nothing."""
    holds = _record(node)
    if holds is None:
        return WHOLE_NODE_SCORE, [UNREADABLE]
    held = set(_record(previous) or ())
    if held & WHOLE_NODE:
        return 0, []
    gained = [
        item
        for item in holds
        # Writing includes reading.
        if item not in held and item.removesuffix(READ_ONLY) not in held
    ]
    if not gained:
        return 0, []
    return (
        WHOLE_NODE_SCORE if WHOLE_NODE & set(gained) else PART_OF_NODE_SCORE
    ), gained


# A namespace without the label enforces nothing, unless the cluster has
# another default.
LEVELS = {"privileged": 0, None: 0, "baseline": 1, "restricted": 2}


def pod_security_score(previous: Node | None, node: Node) -> int:
    """The points for a namespace that enforces less than before."""
    if previous is None:
        return 0
    before, after = (
        (side.metadata or {}).get("pod_security") for side in (previous, node)
    )
    # A level that does not exist may have been any, and enforces none.
    had = LEVELS.get(before, 2) if isinstance(before, str | None) else 2
    has = LEVELS.get(after, 0) if isinstance(after, str | None) else 0
    if has >= had:
        return 0
    return PART_OF_NODE_SCORE if has else WHOLE_NODE_SCORE
