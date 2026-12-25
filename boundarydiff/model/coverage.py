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

    @classmethod
    def collect(
        cls,
        inputs: Iterable[str],
        gaps: Iterable[CoverageGap],
        origins: Iterable[str] = (),
        unmodeled_resources: int = 0,
    ) -> ScanCoverage:
        return cls(
            tuple(sorted(set(inputs))),
            tuple(sorted(set(gaps))),
            tuple(sorted(set(origins))),
            unmodeled_resources,
        )

    @property
    def status(self) -> str:
        if self.gaps:
            return "incomplete"
        return "complete" if self.inputs else "empty"
