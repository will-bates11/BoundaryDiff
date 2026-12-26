from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass


@dataclass(frozen=True, order=True)
class CoverageGap:
    code: str
    file: str
    resource: str
    message: str


@dataclass(frozen=True)
class ScanCoverage:
    inputs: tuple[str, ...] = ()
    gaps: tuple[CoverageGap, ...] = ()
    origins: tuple[str, ...] = ()
    # Terraform resources of a type that is not evaluated. Those that can
    # grant access or expose an endpoint are also reported as gaps.
    unmodeled_resources: int = 0
    # Paths that the scan was told not to read: a directory with a trailing
    # slash, or a file. Nothing under them is analyzed. They are no gaps,
    # since leaving them out was asked for, so they are listed here for the
    # reader to judge.
    excluded: tuple[str, ...] = ()
    # The files under the excluded paths that the scan would otherwise have
    # read, by name alone. What an excluded directory holds is up to the
    # author of a change, so a diff compares the lists of its two sides.
    # None where a scan with excluded paths recorded no list, which a version
    # before 0.41.0 did not: that is not a list without files.
    excluded_inputs: tuple[str, ...] | None = ()

    @classmethod
    def collect(
        cls,
        inputs: Iterable[str],
        gaps: Iterable[CoverageGap],
        origins: Iterable[str] = (),
        unmodeled_resources: int = 0,
        excluded: Iterable[str] = (),
        excluded_inputs: Iterable[str] | None = (),
    ) -> ScanCoverage:
        return cls(
            tuple(sorted(set(inputs))),
            tuple(sorted(set(gaps))),
            tuple(sorted(set(origins))),
            unmodeled_resources,
            tuple(sorted(set(excluded))),
            None if excluded_inputs is None else tuple(sorted(set(excluded_inputs))),
        )

    @property
    def status(self) -> str:
        if self.gaps:
            return "incomplete"
        return "complete" if self.inputs else "empty"


def removed_inputs(
    base: ScanCoverage | None, head: ScanCoverage | None
) -> tuple[str, ...]:
    """The input files of the base that the head does not read."""
    if base is None or head is None:
        return ()
    return tuple(sorted(set(base.inputs) - set(head.inputs)))


def new_excluded_inputs(
    base: ScanCoverage | None, head: ScanCoverage | None
) -> tuple[str, ...]:
    """The files under an excluded path of the head that the base does not
    list. Empty where either scan recorded no list: what is new cannot then
    be told, which is for the caller to report where it matters."""
    if base is None or head is None:
        return ()
    if base.excluded_inputs is None or head.excluded_inputs is None:
        return ()
    return tuple(sorted(set(head.excluded_inputs) - set(base.excluded_inputs)))


def listed(paths: Sequence[str], limit: int = 5) -> str:
    """The first paths by name and a count of the rest, so that a message
    stays readable whatever a directory holds."""
    names = ", ".join(paths[:limit])
    rest = len(paths) - limit
    return f"{names} and {rest} more" if rest > 0 else names
