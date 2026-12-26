"""The build of BoundaryDiff that wrote an artifact.

How a resource is classified changes between versions. Two scans that were
written by different versions differ where the infrastructure does not, so an
artifact records what wrote it, and two scans are comparable only when both
records are present and equal.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from importlib.metadata import PackageNotFoundError, version
from typing import Any

# A name and a version are short tokens. A record is copied into reports and
# messages, and this keeps it from carrying any other text there.
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+!-]{0,63}")


@dataclass(frozen=True)
class Generator:
    name: str
    version: str

    def __str__(self) -> str:
        return f"{self.name} {self.version}"


def this_build() -> Generator | None:
    """What is running now. None where the version is not known, which is a
    checkout that was not installed. Its artifacts then carry no record."""
    try:
        return Generator("boundarydiff", version("boundarydiff"))
    except PackageNotFoundError:
        return None


def read_generator(value: Any) -> Generator:
    if not isinstance(value, dict) or not all(
        isinstance(value.get(key), str) and _TOKEN.fullmatch(value[key])
        for key in ("name", "version")
    ):
        raise ValueError("generator must name a tool and its version")
    return Generator(value["name"], value["version"])


def generator_to_dict(generator: Generator | None) -> dict[str, str] | None:
    return None if generator is None else asdict(generator)


def written_by(generator: Generator | None) -> str:
    return "not recorded" if generator is None else str(generator)


def mismatches(base: Generator | None, head: Generator | None) -> list[str]:
    """Why two scans are not known to come from one version. Empty when they
    do. A scan without a record matches nothing, another such scan included,
    and versions are compared as they are written."""
    missing = [
        f"The {side} scan does not record the version that wrote it"
        for side, generator in (("base", base), ("head", head))
        if generator is None
    ]
    if missing or base == head:
        return missing
    return [
        "The base and head scans were written by different versions: "
        f"{base} and {head}"
    ]
