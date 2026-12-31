"""Security group rules that a plan takes off a group that exists.

The provider records on a security group every rule that it had when it was
last read, those of separate resources too, and a plan carries that record
on. It still lists a rule whose own resource the same plan destroys or edits.
"""

from collections.abc import Iterator
from typing import Any

RULE = "aws_security_group_rule"
DIRECTIONS = {
    "aws_vpc_security_group_ingress_rule": "ingress",
    "aws_vpc_security_group_egress_rule": "egress",
}
# What a rule lets in, by the argument of each resource that names it.
LISTED = {
    "cidr_blocks": "range",
    "ipv6_cidr_blocks": "range",
    "prefix_list_ids": "prefix list",
    "security_groups": "group",
}
SINGLE = {
    "cidr_ipv4": "range",
    "cidr_ipv6": "range",
    "prefix_list_id": "prefix list",
    "source_security_group_id": "group",
    "referenced_security_group_id": "group",
}
ALL_TRAFFIC = "-1"


def _opened(rule: dict[str, Any], protocol: object) -> tuple | None:
    """What a rule opens, or None where it is not written as AWS gives it."""
    if protocol == ALL_TRAFFIC:
        # Its ports have no meaning, and the resources write them differently.
        return (ALL_TRAFFIC,)
    ports = rule.get("from_port"), rule.get("to_port")
    if not isinstance(protocol, str) or not all(type(port) is int for port in ports):
        return None
    return (protocol, *ports)


def _peers(rule: dict[str, Any], group: str) -> Iterator[tuple[str, str]]:
    for argument, kind in LISTED.items():
        listed = rule.get(argument)
        for value in listed if isinstance(listed, list) else ():
            if isinstance(value, str):
                yield kind, value
    for argument, kind in SINGLE.items():
        value = rule.get(argument)
        if isinstance(value, str):
            yield kind, value
    if rule.get("self") is True:
        yield "group", group


class DetachedRules:
    """What the rules of a plan let in before it, and may not after it."""

    def __init__(self) -> None:
        # (group ID, direction, what is opened, kind of the peer, peer)
        self._taken: set[tuple] = set()

    def add(self, resource_type: object, before: object) -> None:
        """Record a rule that the plan destroys or edits, as it was. What it
        is after an edit is a rule of the plan like any other."""
        if not isinstance(before, dict) or not isinstance(resource_type, str):
            return
        direction = DIRECTIONS.get(resource_type)
        protocol = before.get("ip_protocol")
        if resource_type == RULE:
            direction, protocol = before.get("type"), before.get("protocol")
        group = before.get("security_group_id")
        opened = _opened(before, protocol)
        if isinstance(direction, str) and isinstance(group, str) and opened:
            self._taken.update(
                (group, direction, opened, *peer) for peer in _peers(before, group)
            )

    def left(
        self, group: object, direction: str, blocks: list[dict]
    ) -> tuple[list[dict], bool]:
        """The rules in the record of a group without those, and whether that
        leaves any out. A block that has other peers keeps them."""
        if not isinstance(group, str):
            return blocks, False
        result = []
        for block in blocks:
            opened = _opened(block, block.get("protocol"))
            taken = {
                peer
                for peer in _peers(block, group)
                if (group, direction, opened, *peer) in self._taken
            }
            if not taken:
                result.append(block)
                continue
            rest = dict(block)
            for argument, kind in LISTED.items():
                if isinstance(block.get(argument), list):
                    rest[argument] = [
                        value
                        for value in block[argument]
                        if not isinstance(value, str) or (kind, value) not in taken
                    ]
            if ("group", group) in taken:
                rest["self"] = False
            if any(rest.get(argument) for argument in (*LISTED, "self")):
                result.append(rest)
        return result, result != blocks
