"""A Kubernetes scan of several environments.

Overlays or rendered outputs of several environments declare the same
resources. Scanned as one cluster they collapse into one node each. Here
every environment is scanned as a cluster of its own, and the manifests
outside all of them as one more.
"""

from collections.abc import Iterable
from pathlib import Path
from typing import Any

from boundarydiff.diff.diff import edge_key
from boundarydiff.model.boundary import BoundaryGraph, Node
from boundarydiff.model.coverage import CoverageGap, ScanCoverage
from boundarydiff.model.environment import (
    OPTION,
    environment_of,
    is_shared,
    named_environments,
)
from boundarydiff.parsers.json_manifests import manifest_files
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.parsers.source import NO_EXCLUSIONS, PathExclusions


def _merged(graphs: list[BoundaryGraph]) -> BoundaryGraph:
    """One graph of scans that share nothing but the endpoints kept shared."""
    nodes: dict[str, Node] = {}
    gaps: list[CoverageGap] = []
    for graph in graphs:
        for node in graph.nodes:
            kept = nodes.setdefault(node.id, node)
            if kept is node or is_shared(node.id):
                continue
            # Environments are not nested, so their IDs differ. This is a
            # resource outside them whose namespace or name holds a slash.
            gaps.extend(
                CoverageGap(
                    "k8s.node_id_collision",
                    item.evidence[0].file if item.evidence else "",
                    node.id,
                    "Resources inside and outside an environment share this "
                    "node ID and are merged",
                )
                for item in (kept, node)
            )
    edges = {edge_key(edge): edge for graph in graphs for edge in graph.edges}
    reports = [graph.coverage for graph in graphs if graph.coverage is not None]
    return BoundaryGraph(
        nodes=list(nodes.values()),
        edges=list(edges.values()),
        coverage=ScanCoverage.collect(
            (item for report in reports for item in report.inputs),
            [*(gap for report in reports for gap in report.gaps), *gaps],
            (origin for report in reports for origin in report.origins),
        ),
        unmounted=[edge for graph in graphs for edge in graph.unmounted],
    )


def parse_k8s_environments(
    path: str,
    environments: Iterable[str] = (),
    *,
    exclusions: PathExclusions = NO_EXCLUSIONS,
    **options: Any,
) -> BoundaryGraph:
    """Scan manifests whose named directories are environments of their own.

    The options are those of parse_k8s_manifests and apply to every
    environment. Without environments this is that scan. A file belongs to
    the environment whose directory holds it by its path below the scan
    root, so nothing is read that the scan would not read anyway, and a
    directory that does not exist is an environment without resources.
    """
    roots = named_environments(environments)
    if not roots:
        return parse_k8s_manifests(path, exclusions=exclusions, **options)
    if not Path(path).is_dir():
        raise ValueError(f"{OPTION} applies to a directory of manifests")
    files: dict[str | None, list[tuple[str, str | None]]] = {None: []}
    for root in roots:
        files[root] = []
    for relative, text in manifest_files(path, exclusions):
        files[environment_of(relative, roots)].append((relative, text))
    return _merged(
        [
            parse_k8s_manifests(path, manifests=manifests, environment=root, **options)
            for root, manifests in files.items()
        ]
    )
