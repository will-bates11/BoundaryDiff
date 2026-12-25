"""Read manifest YAML the way Kubernetes reads it.

Kubernetes converts a manifest to JSON before the API server sees it, with a
library that has its own rules for what an unquoted value is. PyYAML follows
YAML 1.1 and differs in both directions: it reads ``2001-01-01`` as a date and
``12:30`` as the number 750, which Kubernetes reads as text, and it reads
``y``, ``0o10``, and ``1e3`` as text, which Kubernetes reads as true, 8, and
1000. A name, a port, or a label that is read as another type no longer is
what the cluster sees.

The rules here are those of ``resolve`` in the YAML library that
``sigs.k8s.io/yaml`` v1.4.0 uses, and ``tests/kubernetes_yaml`` records what
that library reads for each kind of value.
"""

import math
import re
from typing import Any

import yaml

BOOL = "tag:yaml.org,2002:bool"
FLOAT = "tag:yaml.org,2002:float"
INT = "tag:yaml.org,2002:int"
MERGE = "tag:yaml.org,2002:merge"
NULL = "tag:yaml.org,2002:null"
STR = "tag:yaml.org,2002:str"

# Every other spelling, such as ``yEs`` or ``NaN``, is text.
WORDS: dict[str, tuple[str, Any]] = {
    **dict.fromkeys(("y", "Y", "yes", "Yes", "YES"), (BOOL, True)),
    **dict.fromkeys(("true", "True", "TRUE", "on", "On", "ON"), (BOOL, True)),
    **dict.fromkeys(("n", "N", "no", "No", "NO"), (BOOL, False)),
    **dict.fromkeys(("false", "False", "FALSE", "off", "Off", "OFF"), (BOOL, False)),
    **dict.fromkeys(("", "~", "null", "Null", "NULL"), (NULL, None)),
    **dict.fromkeys((".nan", ".NaN", ".NAN"), (FLOAT, math.nan)),
    **dict.fromkeys((".inf", ".Inf", ".INF"), (FLOAT, math.inf)),
    **dict.fromkeys(("+.inf", "+.Inf", "+.INF"), (FLOAT, math.inf)),
    **dict.fromkeys(("-.inf", "-.Inf", "-.INF"), (FLOAT, -math.inf)),
    "<<": (MERGE, "<<"),
}
# An integer in base 10, 16, 2, or 8. A leading zero alone also means base 8.
INTEGER = re.compile(
    r"([-+]?)(?:0[xX]([0-9a-fA-F]+)|0[bB]([01]+)|0[oO]([0-7]+)|0([0-7]*)|([1-9][0-9]*))"
)
DECIMAL = re.compile(r"[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?")
# A value that starts with a point keeps its underscores until it is parsed,
# so they must stand between digits.
POINT_DECIMAL = re.compile(r"\.[0-9]+(?:_[0-9]+)*(?:[eE][-+]?[0-9]+(?:_[0-9]+)*)?")
SIGNED = range(-(2**63), 2**63)
UNSIGNED = range(2**64)


def _number(value: float) -> int | float:
    """A decimal as JSON holds it: without a fraction it is an integer."""
    if value.is_integer() and int(value) in SIGNED:
        return int(value)
    return value


def _decimal(text: str) -> float | None:
    value = float(text)
    # A value too large for a 64 bit float is text.
    return value if math.isfinite(value) else None


def _integer(text: str) -> int | None:
    match = INTEGER.fullmatch(text)
    if match is None:
        return None
    sign, hexadecimal, binary, octal, zero_octal, decimal = match.groups()
    if hexadecimal is not None:
        value = int(hexadecimal, 16)
    elif binary is not None:
        value = int(binary, 2)
    elif octal is not None:
        value = int(octal, 8)
    elif zero_octal is not None:
        value = int(zero_octal or "0", 8)
    else:
        value = int(decimal)
    if sign == "-":
        value = -value
    # A sign is read only for a number that fits 64 signed bits.
    return value if value in (SIGNED if sign else UNSIGNED) else None


def read_plain(text: str) -> tuple[str, Any]:
    """The tag and the value that Kubernetes reads an unquoted scalar as."""
    if text in WORDS:
        return WORDS[text]
    first = text[:1]
    if first == ".":
        if POINT_DECIMAL.fullmatch(text):
            value = _decimal(text.replace("_", ""))
            if value is not None:
                return FLOAT, _number(value)
    elif first and first in "+-0123456789":
        digits = text.replace("_", "")
        integer = _integer(digits)
        if integer is not None:
            return INT, integer
        if DECIMAL.fullmatch(digits):
            value = _decimal(digits)
            if value is not None:
                return FLOAT, _number(value)
    return STR, text


def _key(key: Any) -> Any:
    """A mapping key as the conversion to JSON writes it: as text.

    A fraction is written as Python writes it. Kubernetes writes one of a
    million or more with an exponent, which is the one spelling that differs.
    """
    if isinstance(key, bool):
        return "true" if key else "false"
    if isinstance(key, int):
        return str(key)
    if isinstance(key, float):
        if math.isnan(key):
            return ".nan"
        if math.isinf(key):
            return ".inf" if key > 0 else "-.inf"
        return repr(key)
    return key


class ManifestLoader(yaml.SafeLoader):
    """SafeLoader that reads scalars and keys as Kubernetes does.

    A value tagged ``!!timestamp``, ``!!binary``, or ``!!set`` is still read
    as PyYAML reads it.
    """

    def compose_scalar_node(self, anchor: Any) -> Any:
        event = self.peek_event()
        if event.tag == "!":
            # The tag that names no type means text, whatever the value
            # looks like. PyYAML would read the value as if it had no tag.
            event.tag = STR
        return super().compose_scalar_node(anchor)

    def resolve(self, kind: Any, value: Any, implicit: Any) -> Any:
        if kind is yaml.ScalarNode and implicit[0]:
            return read_plain(value)[0]
        return super().resolve(kind, value, implicit)

    def construct_mapping(self, node: Any, deep: bool = False) -> dict:
        mapping = super().construct_mapping(node, deep=deep)
        return {_key(key): value for key, value in mapping.items()}

    def construct_resolved(self, node: yaml.ScalarNode) -> Any:
        """Read a boolean, a number, or null, whether tagged or not."""
        tag, value = read_plain(self.construct_scalar(node))
        if tag == node.tag or (tag, node.tag) == (INT, FLOAT):
            return value
        raise yaml.constructor.ConstructorError(
            None,
            None,
            f"cannot read {node.value!r} as {node.tag}",
            node.start_mark,
        )

    def construct_merge(self, node: yaml.ScalarNode) -> str:
        """``<<`` merges only as a key. Anywhere else it is text."""
        return self.construct_scalar(node)


for _tag in (BOOL, FLOAT, INT, NULL):
    ManifestLoader.add_constructor(_tag, ManifestLoader.construct_resolved)
ManifestLoader.add_constructor(MERGE, ManifestLoader.construct_merge)
