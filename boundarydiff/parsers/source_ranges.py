"""Lists of address ranges that a load balancer takes requests from."""

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass
from ipaddress import ip_network
from typing import Any

from boundarydiff.model.boundary import Exposure, ExposureState
from boundarydiff.parsers.network_policy import cidr_peer

ANNOTATION = "service.beta.kubernetes.io/load-balancer-source-ranges"
# From the least open. What reaches a balancer is as open as the most open of
# its ranges.
OPENNESS = (ExposureState.PRIVATE, ExposureState.UNKNOWN, ExposureState.PUBLIC)
# A longer list is its digest. The text stands on every relationship of the
# load balancer.
MAX_LISTED = 20
UNREAD = "ranges that cannot be read"


@dataclass(frozen=True)
class Ranges:
    """The ranges of one load balancer. None for a list that cannot be read,
    which says nothing about who is let in."""

    blocks: tuple[str, ...] | None

    @property
    def text(self) -> str:
        if self.blocks is None:
            return UNREAD
        if len(self.blocks) > MAX_LISTED:
            digest = hashlib.sha256(",".join(self.blocks).encode()).hexdigest()
            return f"{len(self.blocks)} ranges (sha256:{digest})"
        return ", ".join(self.blocks) or "no address"

    def limit(self, exposure: Exposure) -> Exposure:
        """The exposure of a load balancer that takes these ranges alone.

        A balancer without a public address stays private, and one whose
        exposure is not established stays so. A public address that only some
        addresses reach is as open as in a network policy: a range that is
        neither private nor every address is unknown.
        """
        basis = f"{exposure.basis}, limited to {self.text}"
        if exposure.state != ExposureState.PUBLIC:
            return Exposure(exposure.state, basis)
        if not self.blocks:
            return Exposure(ExposureState.UNKNOWN, basis)
        states = [cidr_peer({"cidr": block})[2].state for block in self.blocks]
        return Exposure(max(states, key=OPENNESS.index), basis)


def ranges(values: Any) -> Ranges:
    """The ranges of a list. Host bits are dropped, as the controllers do."""
    if not isinstance(values, Iterable) or isinstance(values, str | dict):
        return Ranges(None)
    blocks = set()
    for value in values:
        if not isinstance(value, str):
            return Ranges(None)
        try:
            blocks.add(str(ip_network(value.strip(), strict=False)))
        except ValueError:
            return Ranges(None)
    return Ranges(tuple(sorted(blocks)))


def annotated(annotations: dict, key: str) -> Ranges | None:
    """The ranges of an annotation, separated by commas. None without any."""
    value = annotations.get(key)
    if value is None or not str(value).strip():
        return None
    return ranges(str(value).split(","))
