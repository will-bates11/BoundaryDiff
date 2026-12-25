"""Manifest values as JSON can hold them.

YAML reads more types than JSON has: an unquoted date, a set, binary data, and
numbers that are not finite. A value copied from a manifest into the graph is
converted here first, so that the artifact can always be written, is strict
JSON, and reads back as what was recorded.
"""

import datetime
import math
from typing import Any

# Deeper than any manifest field that is recorded, and well inside the depth
# that the JSON encoder can write.
MAX_DEPTH = 100


def _key(key: Any) -> str:
    """A mapping key as the JSON encoder would write it."""
    if isinstance(key, str):
        return key
    if key is None:
        return "null"
    if isinstance(key, bool):
        return "true" if key else "false"
    if isinstance(key, float) and math.isfinite(key):
        return repr(key)
    if isinstance(key, datetime.date):
        return key.isoformat()
    return str(key)


def _plain(value: Any, parents: tuple[int, ...]) -> Any:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, datetime.date):
        return value.isoformat()
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if isinstance(value, (dict, list, tuple, set, frozenset)):
        if id(value) in parents:
            raise ValueError("value contains itself")
        if len(parents) >= MAX_DEPTH:
            raise ValueError("value is nested too deeply")
        parents = (*parents, id(value))
        if isinstance(value, dict):
            return {_key(key): _plain(item, parents) for key, item in value.items()}
        if isinstance(value, (set, frozenset)):
            # YAML defines a set as a mapping of its members to null. Sorted,
            # because the order of a set differs from one run to the next.
            return {key: None for key in sorted(_key(item) for item in value)}
        return [_plain(item, parents) for item in value]
    return str(value)


def plain(value: Any) -> Any:
    """A copy of ``value`` that holds only what JSON can represent.

    Raises ValueError for a value that contains itself, which a YAML alias can
    build, and for one nested more than MAX_DEPTH deep.
    """
    return _plain(value, ())
