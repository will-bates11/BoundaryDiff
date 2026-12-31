from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass


@dataclass(frozen=True, order=True)
class CoverageGap:
    code: str
    file: str
    resource: str
    message: str
    # A digest of the source behind the gap, or "" where the scan records
    # none. It is not evaluated, so the digest alone can tell of a change.
    content: str = ""

    @property
    def key(self) -> tuple[str, str, str]:
        """What names a gap. The words of its message are not part of it."""
        return self.code, self.file, self.resource

    @property
    def place(self) -> str:
        return f"{self.code} in {self.file} ({self.resource})"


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


def _by_key(gaps: Iterable[CoverageGap]) -> dict[tuple, dict[str, CoverageGap]]:
    """The gaps of a scan by what names them, and by their content: two
    resources of different types can have one label."""
    found: dict[tuple, dict[str, CoverageGap]] = {}
    for gap in gaps:
        found.setdefault(gap.key, {}).setdefault(gap.content, gap)
    return found


def _compare_gaps(
    base: ScanCoverage | None, head: ScanCoverage | None
) -> tuple[tuple[CoverageGap, ...], tuple[CoverageGap, ...]]:
    if base is None or head is None:
        return (), ()
    before, after = _by_key(base.gaps), _by_key(head.gaps)
    # What left its file, by what does not depend on the file.
    moved = Counter(
        (gap.code, gap.resource, content)
        for key, held in before.items()
        for content, gap in held.items()
        if content and content not in after.get(key, {})
    )
    new: list[CoverageGap] = []
    changed: list[CoverageGap] = []
    for key, held in after.items():
        known = before.get(key, {})
        if known and ("" in known or "" in held):
            # One of the scans records no content, so nothing shows that the
            # gap is another one.
            continue
        gone = len(known.keys() - held.keys())
        for content in sorted(held.keys() - known.keys()):
            gap = held[content]
            if gone:
                gone -= 1
                changed.append(gap)
            elif content and moved[gap.code, gap.resource, content]:
                moved[gap.code, gap.resource, content] -= 1
            else:
                new.append(gap)
    return tuple(sorted(new)), tuple(sorted(changed))


def new_gaps(
    base: ScanCoverage | None, head: ScanCoverage | None
) -> tuple[CoverageGap, ...]:
    """The gaps of the head that the base does not have. One that moved to
    another file as it was is not new."""
    return _compare_gaps(base, head)[0]


def changed_gaps(
    base: ScanCoverage | None, head: ScanCoverage | None
) -> tuple[CoverageGap, ...]:
    """The gaps of both scans behind which something changed."""
    return _compare_gaps(base, head)[1]


def listed(paths: Sequence[str], limit: int = 5) -> str:
    """The first paths by name and a count of the rest, so that a message
    stays readable whatever a directory holds."""
    names = ", ".join(paths[:limit])
    rest = len(paths) - limit
    return f"{names} and {rest} more" if rest > 0 else names
