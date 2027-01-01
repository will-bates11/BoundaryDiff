"""The ports that a security group rule opens, in the form of an artifact."""

import re
from typing import Any

from boundarydiff.model.boundary import ALL_TRAFFIC

PROTOCOLS = {
    "1": "icmp",
    "6": "tcp",
    "17": "udp",
    "58": "icmpv6",
    "all": "-1",
}
PORTS = ("tcp", "udp")
TYPES = ("icmp", "icmpv6")
PROTOCOL = re.compile(r"[a-z0-9]{1,16}")
MAX_PORT = 65535


def _number(value: Any) -> int | None:
    if isinstance(value, str) and re.fullmatch(r"-?[0-9]{1,5}", value):
        return int(value)
    return value if type(value) is int else None


def rule_ports(first: Any, last: Any, protocol: Any) -> tuple[str, ...]:
    """The ports of a rule, such as `TCP 443` or `TCP 0-1023`, or nothing
    where the values do not say them.

    AWS reads the ports of ICMP as a type and a code, and those of every
    protocol but TCP and UDP not at all.
    """
    if type(protocol) is int:
        protocol = str(protocol)
    if not isinstance(protocol, str):
        return ()
    protocol = PROTOCOLS.get(protocol.lower(), protocol.lower())
    if protocol == "-1":
        return (ALL_TRAFFIC,)
    if not PROTOCOL.fullmatch(protocol):
        return ()
    name = protocol.upper()
    if protocol not in (*PORTS, *TYPES):
        return (name,)
    start, end = _number(first), _number(last)
    if start is None or end is None:
        return ()
    if protocol in TYPES:
        if start == -1:
            return (name,)
        code = "" if end == -1 else f" code {end}"
        return (f"{name} type {start}{code}",)
    if not 0 <= start <= end <= MAX_PORT:
        return ()
    return (f"{name} {start}" if start == end else f"{name} {start}-{end}",)
