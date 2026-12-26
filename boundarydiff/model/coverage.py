from __future__ import annotations

from collections.abc import Iterable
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

    @classmethod
    def collect(
        cls,
        inputs: Iterable[str],
        gaps: Iterable[CoverageGap],
        origins: Iterable[str] = (),
        unmodeled_resources: int = 0,
        excluded: Iterable[str] = (),
    ) -> ScanCoverage:
        return cls(
            tuple(sorted(set(inputs))),
            tuple(sorted(set(gaps))),
            tuple(sorted(set(origins))),
            unmodeled_resources,
            tuple(sorted(set(excluded))),
        )

    @property
    def status(self) -> str:
        if self.gaps:
            return "incomplete"
        return "complete" if self.inputs else "empty"
