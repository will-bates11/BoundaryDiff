"""Compare what the network policies of a workload select on two sides.

A scan records the selectors that admit traffic to a workload
(network_peers) and the rules in and around a cluster-wide Deny
(cluster_network_rules). Neither says which pods a selector takes in a
cluster, so a change is compared by the selectors alone: it is safe only
where they show that it admits no more, or denies no less, than before.
Everything else is reported.

Artifacts are untrusted input. A part that cannot be read shows nothing, and
a comparison that takes too long ends as one that shows nothing.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, ip_network
from typing import Any

# Requirements and ports read over one comparison. A record that a scan
# writes is limited in size and stays well below.
MAX_STEPS = 500_000
PORTS = re.compile(r"(\S+) ([0-9]{1,5})(?:-([0-9]{1,5}))?")
OPERATORS = {"In": True, "NotIn": True, "Exists": False, "DoesNotExist": False}
ADMIN = "admin"
TIERS = (ADMIN, "baseline")
ALLOW, DENY, PASS = "allow", "deny", "pass"


class _TooLong(Exception):
    """The comparison took more steps than a record of a scan needs."""


class _Steps:
    def __init__(self) -> None:
        self.left = MAX_STEPS

    def take(self, count: int) -> None:
        self.left -= count
        if self.left < 0:
            raise _TooLong


@dataclass
class _Label:
    """What a selector asks of one label key."""

    present: bool = False
    absent: bool = False
    among: frozenset[str] | None = None
    none_of: frozenset[str] = frozenset()

    def implies(self, wanted: "_Label") -> bool:
        """Whether every label that fits this one fits the other."""
        if wanted.absent and not self.absent:
            return False
        if (wanted.present or wanted.among is not None) and not self.present:
            return False
        if wanted.among is not None and (
            self.among is None or not self.among - self.none_of <= wanted.among
        ):
            return False
        # NotIn takes what lacks the key.
        return (
            self.absent
            or wanted.none_of <= self.none_of
            or self.among is not None
            and not (self.among - self.none_of) & wanted.none_of
        )

    def excludes(self, other: "_Label") -> bool:
        """Whether no label fits both."""
        return (
            self.absent
            and other.present
            or self.present
            and other.absent
            or self.among is not None
            and other.among is not None
            and not (self.among - self.none_of) & (other.among - other.none_of)
        )


Selector = dict[str, _Label]


@dataclass(frozen=True)
class _Pods:
    namespaces: Selector
    pods: Selector
    size: int


Peer = _Pods | IPv4Network | IPv6Network


def _texts(value: Any) -> list[str] | None:
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return value
    return None


def _selector(value: Any) -> Selector | None:
    if not isinstance(value, list):
        return None
    read: Selector = {}
    for item in value:
        if not isinstance(item, list) or len(item) != 3:
            return None
        key, operator, held = item[0], item[1], _texts(item[2])
        if (
            not isinstance(key, str)
            or not isinstance(operator, str)
            or operator not in OPERATORS
            or held is None
            or bool(held) != OPERATORS[operator]
        ):
            return None
        label = read.setdefault(key, _Label())
        if operator == "In":
            among = frozenset(held)
            label.among = among if label.among is None else label.among & among
            label.present = True
        elif operator == "NotIn":
            label.none_of |= frozenset(held)
        elif operator == "Exists":
            label.present = True
        else:
            label.absent = True
    return read


def _size(value: list) -> int:
    return sum(1 + len(item[2]) for item in value)


def _peer(value: Any) -> Peer | None:
    if not isinstance(value, dict):
        return None
    if "network" in value:
        network = value["network"]
        try:
            return ip_network(network) if isinstance(network, str) else None
        except ValueError:
            return None
    namespaces = _selector(value.get("namespaces"))
    pods = _selector(value.get("pods"))
    if namespaces is None or pods is None:
        return None
    return _Pods(
        namespaces, pods, 1 + _size(value["namespaces"]) + _size(value["pods"])
    )


def _implies(held: Selector, wanted: Selector) -> bool:
    anything = _Label()
    return all(held.get(key, anything).implies(wanted[key]) for key in wanted)


def _peer_covers(wide: Peer, narrow: Peer, steps: _Steps) -> bool:
    if isinstance(wide, _Pods) and isinstance(narrow, _Pods):
        steps.take(wide.size + narrow.size)
        return _implies(narrow.namespaces, wide.namespaces) and _implies(
            narrow.pods, wide.pods
        )
    steps.take(1)
    if isinstance(wide, IPv4Network) and isinstance(narrow, IPv4Network):
        return narrow.subnet_of(wide)
    if isinstance(wide, IPv6Network) and isinstance(narrow, IPv6Network):
        return narrow.subnet_of(wide)
    return False


def _port_covers(wide: str, narrow: str) -> bool:
    if wide == narrow or " " not in wide and narrow.startswith(f"{wide} "):
        return True
    outer, inner = PORTS.fullmatch(wide), PORTS.fullmatch(narrow)
    if outer is None or inner is None or outer[1] != inner[1]:
        return False
    return int(outer[2]) <= int(inner[2]) and int(inner[3] or inner[2]) <= int(
        outer[3] or outer[2]
    )


def _ports_cover(wide: Sequence[str], narrow: Sequence[str], steps: _Steps) -> bool:
    """No ports stand for all traffic."""
    if not wide:
        return True
    steps.take(len(wide) * len(narrow))
    return bool(narrow) and all(
        any(_port_covers(outer, port) for outer in wide) for port in narrow
    )


@dataclass(frozen=True)
class _Entry:
    """A peer that is admitted, with its ports."""

    peer: Peer
    ports: list[str]
    # Whether the peer is all that is admitted: a range may have exceptions.
    whole: bool
    # What Pass rules hand on before it is read. None when that is not known.
    passes: tuple["_Entry", ...] | None


def _entry(value: Any) -> _Entry | None:
    peer = _peer(value)
    ports = _texts(value.get("ports")) if isinstance(value, dict) else None
    if peer is None or ports is None:
        return None
    held = value.get("after_pass", [])
    passes = [_entry(item) for item in held] if isinstance(held, list) else [None]
    read = tuple(item for item in passes if item is not None)
    return _Entry(
        peer,
        ports,
        "except" not in value,
        read if len(read) == len(passes) else None,
    )


def _entry_covers(wide: _Entry, narrow: _Entry, steps: _Steps) -> bool:
    return (
        wide.whole
        and _peer_covers(wide.peer, narrow.peer, steps)
        and _ports_cover(wide.ports, narrow.ports, steps)
    )


def _disjoint(one: Peer, other: Peer) -> bool:
    """Whether no pod fits both peers."""
    return (
        isinstance(one, _Pods)
        and isinstance(other, _Pods)
        and any(
            left[key].excludes(right[key])
            for left, right in (
                (one.namespaces, other.namespaces),
                (one.pods, other.pods),
            )
            for key in left.keys() & right.keys()
        )
    )


def _passes_kept(base: _Entry, head: _Entry, steps: _Steps) -> bool:
    """Whether what a Pass of the base took from an entry never reaches the
    one of the head."""
    if base.passes is None:
        return False
    for taken in base.passes:
        steps.take(1 + len(head.passes or ()))
        if _disjoint(taken.peer, head.peer):
            continue
        if not any(
            _entry_covers(item, taken, steps) or _entry_covers(item, head, steps)
            for item in head.passes or ()
        ):
            return False
    return True


def _covered(value: Any, base: list, by: list[_Entry], steps: _Steps) -> bool:
    entry = _entry(value)
    if entry is None:
        return False
    if any(
        _entry_covers(held, entry, steps) and _passes_kept(held, entry, steps)
        for held in by
    ):
        return True
    # What is not compared in parts is the same where it is written alike.
    steps.take(len(base))
    return value in base


def _has_own_node(value: Any, by: list[_Entry], steps: _Steps) -> bool:
    """Whether a new relationship shows an entry: it is with a peer outside
    the scan, and the base had none with that peer."""
    if not isinstance(value, dict) or value.get("in_scan") is not False:
        return False
    entry = _entry(value)
    return entry is None or not any(_entry_covers(held, entry, steps) for held in by)


def admits_no_more(base: Any, head: Any, shown_elsewhere: bool = False) -> bool:
    """Whether the entries of the head admit nothing that those of the base
    did not. With shown_elsewhere, a peer outside the scan is passed over: a
    relationship of its own shows it."""
    if base == head:
        return True
    if not isinstance(base, list) or not isinstance(head, list):
        # The digest of a record that was too long says only that it changed.
        return False
    by = [entry for entry in map(_entry, base) if entry is not None]
    steps = _Steps()
    try:
        return all(
            shown_elsewhere
            and _has_own_node(entry, by, steps)
            or _covered(entry, base, by, steps)
            for entry in head
        )
    except _TooLong:
        return False


def selects_all_of(base: Any, head: Any) -> bool:
    """Whether the selectors of the head certainly take every pod that those
    of the base took."""
    if not isinstance(base, list) or not isinstance(head, list):
        return base == head
    return admits_no_more(
        *(
            [{**item, "ports": []} for item in side if isinstance(item, dict)]
            for side in (head, base)
        )
    )


def holds_entries(base: Any, head: Any) -> bool:
    """Whether the head holds every entry of the base as it is written."""
    if not isinstance(base, list) or not isinstance(head, list):
        return False
    if len(base) * len(head) > MAX_STEPS:
        return False
    return all(entry in head for entry in base)


@dataclass(frozen=True)
class _Rule:
    index: int
    action: str
    tier: str
    group: int
    policy: int
    peers: tuple[Peer, ...]
    ports: tuple[str, ...]

    def may_precede(self, other: "_Rule") -> bool:
        """Which of two policies of one group is read first is not defined."""
        if self.group != other.group:
            return self.group < other.group
        return self.policy != other.policy or self.index < other.index

    def precedes(self, other: "_Rule") -> bool:
        return self.may_precede(other) and not other.may_precede(self)

    def hands_past(self, other: "_Rule") -> bool:
        """A Pass of the admin tier leads to the baseline tier."""
        return self.action == PASS and self.tier == ADMIN != other.tier


def _rule(index: int, value: Any) -> _Rule | None:
    if not isinstance(value, dict):
        return None
    action, tier, order = value.get("action"), value.get("tier"), value.get("order")
    held, ports = value.get("peers"), _texts(value.get("ports"))
    if (
        action not in (ALLOW, DENY, PASS)
        or tier not in TIERS
        or not isinstance(order, list)
        or len(order) != 2
        or any(type(part) is not int for part in order)
        or not isinstance(held, list)
        or ports is None
    ):
        return None
    peers = tuple(peer for peer in map(_peer, held) if peer is not None)
    if len(peers) != len(held):
        return None
    return _Rule(index, action, tier, order[0], order[1], peers, tuple(ports))


def _rules(value: list) -> list[_Rule] | None:
    rules = [_rule(index, item) for index, item in enumerate(value)]
    read = [rule for rule in rules if rule is not None]
    return read if len(read) == len(rules) else None


class _Denies:
    def __init__(self, base: list[_Rule], head: list[_Rule]) -> None:
        self.base = base
        self.head = head
        self.steps = _Steps()
        self._opened: dict[tuple[int, int], bool] = {}

    def takes(self, rule: _Rule, peer: Peer, ports: tuple[str, ...]) -> bool:
        return any(
            _peer_covers(held, peer, self.steps) for held in rule.peers
        ) and _ports_cover(rule.ports, ports, self.steps)

    def taken_before(self, peer: Peer, ports: tuple[str, ...], deny: _Rule) -> bool:
        """Whether a rule of the base decided for this traffic before a Deny
        of the base was read, and did not deny it."""
        return any(
            rule.action != DENY and rule.precedes(deny) and not rule.hands_past(deny)
            # What an earlier Pass took never reached this rule.
            and not (
                rule.tier == ADMIN != deny.tier
                and any(
                    other.action == PASS
                    and other.tier == ADMIN
                    and other.may_precede(rule)
                    for other in self.base
                )
            )
            and self.takes(rule, peer, ports)
            for rule in self.base
        )

    def opens(self, rule: _Rule, deny: _Rule) -> bool:
        """Whether a rule of the head may admit what a Deny of the base
        denied."""
        key = (rule.index, deny.index)
        if key not in self._opened:
            self._opened[key] = not all(
                self.taken_before(peer, rule.ports, deny) for peer in rule.peers
            )
        return self._opened[key]

    def kept(self, peer: Peer, deny: _Rule) -> bool:
        return any(
            rule.action == DENY
            and self.takes(rule, peer, deny.ports)
            and not any(
                other.action != DENY
                and other.may_precede(rule)
                and not other.hands_past(rule)
                and self.opens(other, deny)
                for other in self.head
            )
            for rule in self.head
        )


def denies_kept(base: Any, head: Any) -> bool:
    """Whether the rules of the head deny everything that a Deny of the base
    did: one Deny of the head takes all of it, and what may come before that
    Deny took the same traffic before the one of the base."""
    if base == head:
        return True
    if not isinstance(base, list) or not isinstance(head, list):
        return False
    before, after = _rules(base), _rules(head)
    if before is None or after is None:
        return False
    denies = _Denies(before, after)
    try:
        return all(
            denies.kept(peer, rule)
            for rule in before
            if rule.action == DENY
            for peer in rule.peers
        )
    except _TooLong:
        return False
