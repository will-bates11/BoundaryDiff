"""The address ranges that a security group rule names."""

from collections.abc import Iterable
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, collapse_addresses, ip_network
from typing import Any

from boundarydiff.parsers.terraform_expansion import Values

ARGUMENTS = ("cidr_blocks", "ipv6_cidr_blocks")


@dataclass(frozen=True)
class RuleRanges:
    """Ranges that touch are one, so that two halves of the internet are the
    internet and another way to write a range is no change."""

    # The ranges that hold every address of a version.
    public: tuple[str, ...]
    others: tuple[IPv4Network | IPv6Network, ...]
    # Whether the rule names a range, and whether each that it names is known.
    named: bool
    known: bool

    @property
    def is_public(self) -> bool:
        return bool(self.public)


def _listed(written: Any, values: Values | None) -> tuple[list, bool]:
    """The entries of an argument, and whether they are certain."""
    value, certain = values.of(written) if values else (written, True)
    if value is None:
        return [], certain
    entries = []
    for item in value if isinstance(value, list) else [value]:
        found, sure = values.of(item) if values else (item, True)
        entries.append(found)
        certain = certain and sure
    return entries, certain


def merged(entries: Iterable[Any]) -> tuple[tuple[str, ...], tuple, bool]:
    """The ranges that hold every address, the others, and whether each entry
    is a range."""
    networks: dict[int, list] = {4: [], 6: []}
    known = True
    for entry in entries:
        try:
            if not isinstance(entry, str):
                raise ValueError
            network = ip_network(entry.strip(), strict=False)
        except ValueError:
            known = False
            continue
        networks[network.version].append(network)
    found = [item for held in networks.values() for item in collapse_addresses(held)]
    return (
        tuple(str(item) for item in found if item.prefixlen == 0),
        tuple(item for item in found if item.prefixlen != 0),
        known,
    )


def rule_ranges(rule: dict[str, Any], values: Values | None = None) -> RuleRanges:
    """The ranges of a rule. values works out what the source writes behind a
    name. The default of a variable counts, and is not certain."""
    entries: list = []
    certain = True
    for argument in ARGUMENTS:
        listed, sure = _listed(rule.get(argument), values)
        entries += listed
        certain = certain and sure
    public, others, known = merged(entries)
    return RuleRanges(public, others, bool(entries) or not certain, known and certain)


def open_to_all(written: Any, values: Values | None = None) -> bool:
    """Whether a list of ranges holds every address of a version."""
    return bool(merged(_listed(written, values)[0])[0])
