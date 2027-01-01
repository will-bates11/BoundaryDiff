import json
import os
import subprocess
import tempfile
from dataclasses import asdict
from enum import Enum
from importlib.metadata import version
from pathlib import Path
from threading import Timer
from typing import Any, Dict, Iterable, List, Optional, Tuple

import typer

from boundarydiff.diff.diff import Diff, compute_diff, edge_key
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.artifacts import load_object, read_diff, read_graph
from boundarydiff.model.boundary import BoundaryGraph, NodeType
from boundarydiff.model.coverage import CoverageGap, ScanCoverage
from boundarydiff.model.environment import OPTION as ENVIRONMENT_OPTION
from boundarydiff.model.environment import named_environments
from boundarydiff.model.generator import generator_to_dict, mismatches, this_build
from boundarydiff.model.text import terminal_text
from boundarydiff.parsers.cloud_identity import relate_cloud_identities
from boundarydiff.parsers.environments import parse_k8s_environments
from boundarydiff.parsers.gateway_api import named_gateway_classes
from boundarydiff.parsers.rbac_aggregation import named_label_keys
from boundarydiff.parsers.source import (
    NO_EXCLUSIONS,
    PathExclusions,
    excluded_inputs,
    excluded_paths,
    scanned_name,
)
from boundarydiff.parsers.terraform import SOURCE_ENDINGS, parse_terraform_files
from boundarydiff.parsers.terraform_configuration import PlanConfiguration
from boundarydiff.parsers.terraform_plan import parse_terraform_plan
from boundarydiff.policy.opa import check_policy_opa
from boundarydiff.policy.policy import check_policy
from boundarydiff.render.dot import render_dot
from boundarydiff.render.html import render_html
from boundarydiff.render.json import (
    coverage_to_dict,
    edge_to_dict,
    node_to_dict,
    render_json,
    write_artifact,
)
from boundarydiff.render.md import render_md
from boundarydiff.render.review import (
    coverage_summary,
    exception_line,
    write_review,
)


class Renderer(str, Enum):
    HELM = "helm"
    KUSTOMIZE = "kustomize"


class KubernetesProvider(str, Enum):
    AWS = "aws"
    AZURE = "azure"
    GKE = "gke"


class OutputFormat(str, Enum):
    JSON = "json"
    DOT = "dot"
    MD = "md"
    HTML = "html"
    ALL = "all"


MAX_SNAPSHOT_BYTES = 128 * 1024 * 1024

app = typer.Typer()


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"boundarydiff {version('boundarydiff')}")
        raise typer.Exit()


@app.callback()
def _root(
    show_version: bool = typer.Option(
        False,
        "--version",
        callback=_print_version,
        is_eager=True,
        help="Show the installed version and exit.",
    ),
):
    """Extract trust boundaries from infrastructure code and detect drift."""


def merge_graphs(graphs: List[BoundaryGraph]) -> BoundaryGraph:
    all_nodes = []
    all_edges = []
    for g in graphs:
        all_nodes.extend(g.nodes)
        all_edges.extend(g.edges)
    # Dedup nodes by id
    nodes_dict = {n.id: n for n in all_nodes}
    nodes = list(nodes_dict.values())
    # Dedup edges by (from, to, type, reason)
    edges_dict = {edge_key(e): e for e in all_edges}
    edges = list(edges_dict.values())
    reports = [graph.coverage for graph in graphs if graph.coverage is not None]
    # Endpoints such as the public internet are shared on purpose. Any other
    # node comes from one parser, so a shared ID merges unrelated resources.
    owners: dict[str, int] = {}
    collisions = []
    for index, graph in enumerate(graphs):
        for node in graph.nodes:
            if node.type == NodeType.ENDPOINT:
                continue
            if owners.setdefault(node.id, index) != index:
                collisions.append(
                    CoverageGap(
                        "scan.node_id_collision",
                        node.evidence[0].file if node.evidence else "",
                        node.id,
                        "Kubernetes and Terraform resources share this node ID",
                    )
                )
    # One scan that recorded no list leaves the whole without one.
    files = [report.excluded_inputs for report in reports]
    coverage = (
        ScanCoverage.collect(
            (item for report in reports for item in report.inputs),
            [*(gap for report in reports for gap in report.gaps), *collisions],
            (origin for report in reports for origin in report.origins),
            sum(report.unmodeled_resources for report in reports),
            (item for report in reports for item in report.excluded),
            (
                None
                if any(names is None for names in files)
                else [item for names in files for item in names]
            ),
        )
        if len(reports) == len(graphs)
        else None
    )
    # Every graph that a scan builds is merged here, so this is where it is
    # marked as the work of this build.
    return BoundaryGraph(
        nodes=nodes,
        edges=edges,
        coverage=coverage,
        generator=this_build(),
        moved=[item for graph in graphs for item in graph.moved],
    )


AGGREGATION_LABEL_KEY_HELP = (
    "Label key that decides ClusterRole aggregation in the target cluster, "
    "beyond the keys the scan finds. End it with * to name a prefix. "
    "Repeat for several keys."
)


KUBERNETES_PROVIDER_HELP = (
    "Cloud provider of the target cluster. Only its annotations then decide "
    "whether a Service load balancer is internal."
)


COMPLETE_GATEWAY_CLASS_HELP = (
    "Name of a GatewayClass whose Gateways are all in the scan. Gateways "
    "that share one Service are then evaluated together. Repeat for several "
    "classes."
)


EXCLUDE_HELP = (
    "Path or glob below the scan root that the scan does not read. * and ? "
    "match within one path segment, ** matches any number of segments, and "
    "a directory covers everything in it. Excluded paths are listed in the "
    "coverage of the scan. Repeat for several paths."
)

KUBERNETES_ENVIRONMENT_HELP = (
    "Directory below the scan root whose Kubernetes manifests are one "
    "environment, with / between its parts. It is scanned as a cluster of "
    "its own, and its node IDs carry the directory, as in "
    "workload:overlays/prod/shop:web. Repeat for several environments."
)

# The names of the files that a source scan reads or reports. An excluded
# file is recorded only if it is one of them.
SCANNED_ENDINGS = (".yaml", ".yml", ".json", *SOURCE_ENDINGS)


def _provider(provider: Optional[KubernetesProvider]) -> Optional[str]:
    return provider.value if provider is not None else None


def _build_graph(
    scan_path: str,
    label_keys: Tuple[str, ...] = (),
    provider: Optional[str] = None,
    complete_classes: Iterable[str] = (),
    exclusions: PathExclusions = NO_EXCLUSIONS,
    excluded: Iterable[str] = (),
    environments: Iterable[str] = (),
    excluded_files: Iterable[str] = (),
) -> BoundaryGraph:
    """Scan a directory. excluded are paths that were already taken out of
    it, which a snapshot of a commit is, and excluded_files the files under
    them that a scan would have read."""
    k8s_graph = parse_k8s_environments(
        scan_path,
        environments,
        aggregation_label_keys=label_keys,
        provider=provider,
        complete_gateway_classes=complete_classes,
        exclusions=exclusions,
    )
    tf_graph = parse_terraform_files(scan_path, exclusions)
    graph = merge_graphs(relate_cloud_identities(k8s_graph, tf_graph))
    if exclusions:
        excluded = [*excluded, *excluded_paths(scan_path, exclusions, SCANNED_ENDINGS)]
        excluded_files = [
            *excluded_files,
            *excluded_inputs(scan_path, exclusions, SCANNED_ENDINGS),
        ]
    if graph.coverage is not None:
        graph.coverage = ScanCoverage.collect(
            graph.coverage.inputs,
            graph.coverage.gaps,
            graph.coverage.origins,
            graph.coverage.unmodeled_resources,
            excluded,
            excluded_files,
        )
    return graph


def _run_git(
    repo_path: str, args: List[str], text: bool = True
) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            ["git", "-C", repo_path] + args,
            capture_output=True,
            text=text,
            timeout=30,
        )
    except FileNotFoundError:
        raise RuntimeError(
            "Git executable 'git' not found in PATH. Install Git to use --ref "
            "and pr-diff."
        ) from None


def _is_git_repo(path: str) -> bool:
    result = _run_git(path, ["rev-parse", "--is-inside-work-tree"])
    if result.returncode != 0 and "safe.directory" in result.stderr:
        # Git names the setting when it refuses a repository for its owner.
        # A checkout mounted into a container is the usual case, and calling
        # it "not a repository" would send the reader the wrong way.
        raise RuntimeError(
            f"Git refuses the repository at '{path}' because it is owned by "
            "another user. Run as the owner of the checkout, or name this "
            "path in Git's safe.directory setting."
        )
    return result.returncode == 0 and result.stdout.strip() == "true"


def _resolve_first_ref(repo_path: str, candidates: List[str]) -> Optional[str]:
    for candidate in candidates:
        if not candidate:
            continue
        result = _run_git(
            repo_path,
            ["rev-parse", "--verify", "--end-of-options", f"{candidate}^{{commit}}"],
        )
        if result.returncode == 0:
            return candidate
    return None


# The device names that Windows reserves in every directory, with any
# extension. They are listed here so that a commit is refused alike on every
# system and every version of Python: pathlib held the check for these names
# until Python 3.15 removed it.
WINDOWS_DEVICE_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {
        f"{port}{number}"
        for port in ("COM", "LPT")
        for number in "123456789\u00b9\u00b2\u00b3"
    }
)


# What a name on Windows cannot hold, besides the control characters below a
# space. A commit with such a path is refused on every system, so that it
# gives one result wherever it is scanned.
REFUSED_CHARACTERS = frozenset('"*:<>?|\\')


def _reserved_on_windows(part: str) -> bool:
    """Whether Windows reads one part of a path as a device: its text up to
    the first dot, without the spaces at its end, in any case."""
    return part.partition(".")[0].rstrip(" ").upper() in WINDOWS_DEVICE_NAMES


def _snapshot_prefix(repo_path: str) -> bytes:
    """Where a directory is in its repository, as "infra/prod/", or b"" for
    the top. The name is read as bytes, because it can hold anything."""
    result = _run_git(repo_path, ["rev-parse", "--show-prefix"], text=False)
    if result.returncode != 0:
        raise RuntimeError("Git snapshot export failed")
    return result.stdout.removesuffix(b"\n")


def _snapshot_entries(
    repo_path: str, commit: str, exclusions: PathExclusions = NO_EXCLUSIONS
) -> Tuple[List[Tuple[str, str]], List[str], List[str]]:
    """List the regular files that a commit holds below a directory as
    (object ID, path from that directory), the paths that the exclusions take
    out of it, and the files under those paths that a scan would have read.

    A commit without the directory holds no file of it."""
    prefix = _snapshot_prefix(repo_path)
    # Without its last slash the path also names a file or a link that the
    # commit has in place of the directory, and that is refused below.
    below = [os.fsdecode(prefix.removesuffix(b"/"))] if prefix else []
    listing = subprocess.run(
        [
            "git",
            "-C",
            repo_path,
            "ls-tree",
            "-r",
            "-z",
            "--long",
            "--full-tree",
            commit,
            "--",
            *below,
        ],
        capture_output=True,
        timeout=30,
    )
    if listing.returncode != 0:
        raise RuntimeError("Git snapshot export failed")
    entries = []
    excluded = []
    excluded_files = []
    total = 0
    for record in listing.stdout.split(b"\0"):
        if not record:
            continue
        header, separator, raw_path = record.partition(b"\t")
        fields = header.split()
        if not separator or len(fields) != 4:
            raise RuntimeError("Git snapshot listing is malformed")
        mode, kind, object_id, size = (field.decode("ascii") for field in fields)
        if kind == "commit":
            # A submodule has no content in this repository to scan.
            continue
        if not raw_path.startswith(prefix):
            raise ValueError("The scanned path is not a directory in this commit")
        raw_path = raw_path.removeprefix(prefix)
        try:
            name = raw_path.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Git snapshot contains an unsupported path") from exc
        regular = kind == "blob" and mode in ("100644", "100755")
        covered = exclusions.covering(name)
        if covered is not None:
            # An excluded entry is not exported, whatever its type, name,
            # or size. A directory is recorded as one path. A file is recorded
            # if the scan would have read it, and so is an entry that would
            # have ended the scan. A path that is not UTF-8 cannot be matched
            # and is refused above.
            if covered.endswith("/") or not regular or name.endswith(SCANNED_ENDINGS):
                excluded.append(covered)
            # Listed by its name, as a scan of the directory lists it.
            if scanned_name(name, SCANNED_ENDINGS):
                excluded_files.append(name)
            continue
        if not regular:
            raise ValueError("Git snapshot contains an unsupported entry")
        if any(
            not part
            or part.endswith((".", " "))
            or any(char in REFUSED_CHARACTERS or char < " " for char in part)
            or _reserved_on_windows(part)
            for part in name.split("/")
        ):
            raise ValueError("Git snapshot contains an unsupported path")
        total += int(size)
        if total > MAX_SNAPSHOT_BYTES:
            raise ValueError("Git snapshot exceeds 128 MiB")
        entries.append((object_id, name))
    return entries, sorted(set(excluded)), sorted(excluded_files)


def _export_git_ref(
    repo_path: str,
    ref: str,
    destination: str,
    exclusions: PathExclusions = NO_EXCLUSIONS,
) -> Tuple[List[str], List[str]]:
    """Write the files of a commit below destination, and return the paths
    that the exclusions left out and the files under them that a scan would
    have read."""
    resolved = _run_git(
        repo_path, ["rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"]
    )
    if resolved.returncode != 0:
        raise RuntimeError("Cannot resolve Git ref to a commit")
    entries, excluded, excluded_files = _snapshot_entries(
        repo_path, resolved.stdout.strip(), exclusions
    )
    root = Path(destination)
    # Blobs are read directly so the snapshot is exactly the committed content.
    # git archive would apply the commit's own .gitattributes, and an
    # export-ignore entry there could hide a changed file from the scan.
    with tempfile.TemporaryFile() as requests:
        requests.write("".join(f"{object_id}\n" for object_id, _ in entries).encode())
        requests.seek(0)
        with subprocess.Popen(
            ["git", "-C", repo_path, "cat-file", "--batch"],
            stdin=requests,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as proc:
            assert proc.stdout is not None
            deadline = Timer(60, proc.kill)
            deadline.start()
            try:
                for object_id, name in entries:
                    header = proc.stdout.readline().split()
                    if len(header) != 3 or header[0].decode("ascii") != object_id:
                        raise RuntimeError("Git snapshot export failed or timed out")
                    remaining = int(header[2])
                    target = root.joinpath(*name.split("/"))
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with target.open("xb") as output:
                        while remaining:
                            block = proc.stdout.read(min(remaining, 1024 * 1024))
                            if not block:
                                raise RuntimeError(
                                    "Git snapshot export failed or timed out"
                                )
                            output.write(block)
                            remaining -= len(block)
                    if proc.stdout.read(1) != b"\n":
                        raise RuntimeError("Git snapshot export failed or timed out")
            finally:
                deadline.cancel()
                if proc.poll() is None:
                    proc.kill()
    return excluded, excluded_files


def _scan_graph(
    path: str,
    ref: Optional[str] = None,
    label_keys: Tuple[str, ...] = (),
    provider: Optional[str] = None,
    complete_classes: Iterable[str] = (),
    exclusions: PathExclusions = NO_EXCLUSIONS,
    environments: Iterable[str] = (),
) -> BoundaryGraph:
    if not ref:
        return _build_graph(
            path,
            label_keys,
            provider,
            complete_classes,
            exclusions,
            environments=environments,
        )

    if not _is_git_repo(path):
        raise RuntimeError(f"Path '{path}' is not a git repository, cannot use --ref")

    with tempfile.TemporaryDirectory(prefix="boundarydiff-ref-") as temp_dir:
        # The exclusions are applied to the commit, so an excluded entry is
        # never written and the directory is then scanned whole.
        excluded, excluded_files = _export_git_ref(path, ref, temp_dir, exclusions)
        return _build_graph(
            temp_dir,
            label_keys,
            provider,
            complete_classes,
            excluded=excluded,
            environments=environments,
            excluded_files=excluded_files,
        )


def _detect_pr_refs(
    repo_path: str, base_ref: Optional[str], head_ref: Optional[str]
) -> Tuple[str, str]:
    resolved_base = base_ref
    resolved_head = head_ref

    if not resolved_base:
        env_base = os.getenv("GITHUB_BASE_REF") or os.getenv(
            "CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
        )
        if env_base:
            resolved_base = _resolve_first_ref(
                repo_path, [f"origin/{env_base}", env_base]
            )

    if not resolved_base:
        resolved_base = _resolve_first_ref(
            repo_path, ["origin/main", "main", "origin/master", "master"]
        )

    if not resolved_head:
        env_head = (
            os.getenv("GITHUB_SHA")
            or os.getenv("CI_COMMIT_SHA")
            or os.getenv("GITHUB_HEAD_REF")
            or os.getenv("CI_MERGE_REQUEST_SOURCE_BRANCH_NAME")
        )
        if env_head:
            resolved_head = _resolve_first_ref(
                repo_path, [env_head, f"origin/{env_head}", f"refs/heads/{env_head}"]
            )

    if not resolved_head:
        resolved_head = _resolve_first_ref(repo_path, ["HEAD"])

    if not resolved_base:
        raise RuntimeError(
            "Could not determine base ref automatically. Provide --base-ref explicitly."
        )
    if not resolved_head:
        raise RuntimeError(
            "Could not determine head ref automatically. Provide --head-ref explicitly."
        )

    return resolved_base, resolved_head


def _diff_payload(diff_result: Diff, risk_report: Dict[str, Any]) -> Dict[str, Any]:
    findings = risk_report.get("findings", [])
    edge_risk = {}
    node_risk = {}
    for finding in findings:
        if finding.get("kind") == "edge":
            edge_risk.setdefault(
                (
                    finding.get("from_node"),
                    finding.get("to_node"),
                    finding.get("edge_type"),
                    finding.get("reason"),
                ),
                [],
            ).append(finding)
        elif finding.get("kind") == "node":
            node_risk[finding.get("id")] = finding

    added_nodes = []
    for node in diff_result.added_nodes:
        node_data = node_to_dict(node)
        finding = node_risk.get(node.id)
        if finding:
            node_data["risk_score"] = finding.get("score")
            node_data["severity"] = finding.get("severity")
            node_data["signals"] = finding.get("signals", [])
        added_nodes.append(node_data)

    removed_nodes = [node_to_dict(n) for n in diff_result.removed_nodes]

    added_edges = []
    for edge in diff_result.added_edges:
        edge_data = edge_to_dict(edge)
        matches = edge_risk.get(
            (edge.from_node, edge.to_node, edge.type.value, edge.reason), []
        )
        finding = matches.pop() if matches else None
        if finding:
            edge_data["risk_score"] = finding.get("score")
            edge_data["severity"] = finding.get("severity")
            edge_data["signals"] = finding.get("signals", [])
        added_edges.append(edge_data)

    removed_edges = [edge_to_dict(e) for e in diff_result.removed_edges]

    data = {
        "added_nodes": added_nodes,
        "removed_nodes": removed_nodes,
        "added_edges": added_edges,
        "removed_edges": removed_edges,
        "risk": risk_report,
    }
    if diff_result.base_coverage is not None or diff_result.head_coverage is not None:
        data["coverage"] = {
            "base": coverage_to_dict(diff_result.base_coverage),
            "head": coverage_to_dict(diff_result.head_coverage),
        }
    # The build that wrote this, and the build that wrote each scan. A scan
    # without a record is null.
    if this_build() is not None:
        data["generator"] = generator_to_dict(this_build())
    data["snapshot_generators"] = {
        "base": generator_to_dict(diff_result.base_generator),
        "head": generator_to_dict(diff_result.head_generator),
    }
    if diff_result.moved:
        data["moved"] = [asdict(item) for item in diff_result.moved]
    return data


def _say(message: str, *, fg: Optional[str] = None, err: bool = False) -> None:
    """Print one line. Names in it can come from the scanned input."""
    typer.secho(terminal_text(message), fg=fg, err=err)


def _write_diff_output(
    diff_result: Diff, out_dir: str, risk_report: Dict[str, Any]
) -> None:
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    diff_data = _diff_payload(diff_result, risk_report)

    write_artifact(Path(out_dir) / "diff.json", diff_data)

    write_review(Path(out_dir) / "diff.md", diff_result, risk_report)


def _compute_and_write_diff(
    base_graph: BoundaryGraph, head_graph: BoundaryGraph, out: str
) -> Dict[str, Any]:
    diff_result = compute_diff(base_graph, head_graph)
    risk_report = assess_diff_risk(diff_result, head_graph=head_graph)
    _write_diff_output(diff_result, out, risk_report)
    _say(
        f"Scan coverage: base {coverage_summary(diff_result.base_coverage)}; "
        f"head {coverage_summary(diff_result.head_coverage)}"
    )
    return risk_report


@app.command()
def scan(
    path: Optional[str] = typer.Option(None, "--path", help="Path to the repository"),
    terraform_plan: Optional[Path] = typer.Option(
        None, "--terraform-plan", help="Explicit Terraform show -json plan"
    ),
    terraform_configuration: Optional[Path] = typer.Option(
        None,
        "--terraform-configuration",
        help=(
            "Directory of the root module that the plan was made from. Read "
            "for the dynamic blocks and the policy documents that a plan "
            "leaves out."
        ),
    ),
    rendered_kubernetes: Optional[Path] = typer.Option(
        None, "--rendered-kubernetes", help="Rendered YAML file or directory"
    ),
    rendered_by: Optional[Renderer] = typer.Option(
        None, "--rendered-by", help="Producer of the rendered Kubernetes manifests"
    ),
    require_complete: bool = typer.Option(
        False,
        "--require-complete",
        help="Exit nonzero after writing an incomplete scan",
    ),
    out: str = typer.Option(..., "--out", help="Output directory"),
    ref: Optional[str] = typer.Option(
        None,
        "--ref",
        help="Optional git reference (e.g. HEAD~1, origin/main).",
    ),
    format: OutputFormat = typer.Option(
        OutputFormat.JSON,
        "--format",
        help="Output format: json, dot, md, html, all",
        case_sensitive=False,
    ),
    aggregation_label_key: Optional[List[str]] = typer.Option(
        None, "--aggregation-label-key", help=AGGREGATION_LABEL_KEY_HELP
    ),
    kubernetes_provider: Optional[KubernetesProvider] = typer.Option(
        None,
        "--kubernetes-provider",
        help=KUBERNETES_PROVIDER_HELP,
        case_sensitive=False,
    ),
    complete_gateway_class: Optional[List[str]] = typer.Option(
        None, "--complete-gateway-class", help=COMPLETE_GATEWAY_CLASS_HELP
    ),
    exclude: Optional[List[str]] = typer.Option(None, "--exclude", help=EXCLUDE_HELP),
    kubernetes_environment: Optional[List[str]] = typer.Option(
        None, ENVIRONMENT_OPTION, help=KUBERNETES_ENVIRONMENT_HELP
    ),
):
    """Scan source or explicitly selected resolved inputs for trust boundaries."""
    try:
        label_keys = named_label_keys(aggregation_label_key or [])
        complete_classes = named_gateway_classes(complete_gateway_class or [])
        exclusions = PathExclusions(exclude or [])
        environments = named_environments(kubernetes_environment or [])
        if environments and path is None and rendered_kubernetes is None:
            raise ValueError(
                f"{ENVIRONMENT_OPTION} applies to a directory of manifests"
            )
        if exclusions and path is None:
            raise ValueError("--exclude applies to a source --path")
        resolved = terraform_plan is not None or rendered_kubernetes is not None
        if path is not None and resolved:
            raise ValueError("Choose source --path or explicit resolved inputs")
        if ref and path is None:
            raise ValueError("--ref requires a source --path")
        if terraform_configuration is not None and terraform_plan is None:
            raise ValueError("--terraform-configuration applies to a --terraform-plan")
        if (rendered_kubernetes is None) != (rendered_by is None):
            raise ValueError("Supply both --rendered-kubernetes and --rendered-by")
        if path is not None:
            if not Path(path).is_dir():
                raise ValueError("Scan input must be a directory")
            graph = _scan_graph(
                path=path,
                ref=ref,
                label_keys=label_keys,
                provider=_provider(kubernetes_provider),
                complete_classes=complete_classes,
                exclusions=exclusions,
                environments=environments,
            )
        else:
            graphs = []
            if terraform_plan is not None:
                configuration = (
                    PlanConfiguration(terraform_configuration)
                    if terraform_configuration is not None
                    else None
                )
                graphs.append(parse_terraform_plan(terraform_plan, configuration))
            if rendered_kubernetes is not None and rendered_by is not None:
                rendered = parse_k8s_environments(
                    str(rendered_kubernetes),
                    environments,
                    rendered_by=rendered_by.value,
                    aggregation_label_keys=label_keys,
                    provider=_provider(kubernetes_provider),
                    complete_gateway_classes=complete_classes,
                )
                # A role that a service account names is a role of the plan.
                if graphs:
                    joined, planned = relate_cloud_identities(rendered, graphs[0])
                    graphs = [planned, joined]
                else:
                    graphs = [rendered]
            if not graphs:
                raise ValueError("Supply --path or at least one resolved input")
            graph = merge_graphs(graphs)
    except Exception as e:
        _say(f"Error scanning source: {e}", fg=typer.colors.RED)
        raise typer.Exit(code=1)

    try:
        Path(out).mkdir(parents=True, exist_ok=True)
        if format in [OutputFormat.JSON, OutputFormat.ALL]:
            render_json(graph, out)
        if format in [OutputFormat.DOT, OutputFormat.ALL]:
            render_dot(graph, out)
        if format in [OutputFormat.MD, OutputFormat.ALL]:
            render_md(graph, out)
        if format in [OutputFormat.HTML, OutputFormat.ALL]:
            render_html(graph, out)
    except Exception as e:
        _say(f"Error rendering output: {e}", fg=typer.colors.RED)
        raise typer.Exit(code=1)

    _say(f"Scan coverage: {coverage_summary(graph.coverage)}")
    if path is not None:
        source = f"{path}@{ref}" if ref else path
        _say(f"Scanned {source} and output to {out}")
    else:
        _say(f"Scanned resolved inputs and output to {out}")
    if require_complete and (graph.coverage is None or graph.coverage.gaps):
        _say(
            "Error scanning source: coverage is incomplete or unavailable",
            fg=typer.colors.RED,
        )
        raise typer.Exit(code=1)


@app.command()
def diff(
    base: str = typer.Option(..., "--base", help="Base scan output directory"),
    head: str = typer.Option(..., "--head", help="Head scan output directory"),
    out: str = typer.Option(..., "--out", help="Output directory"),
    require_same_version: bool = typer.Option(
        False,
        "--require-same-version",
        help=(
            "Exit nonzero after writing the diff unless both scans record "
            "the same BoundaryDiff version"
        ),
    ),
):
    """Diff two boundary graphs."""
    try:
        base_graph = read_graph(Path(base) / "boundaries.json")
        head_graph = read_graph(Path(head) / "boundaries.json")
    except (OSError, RecursionError, ValueError) as exc:
        _say(f"Error loading scan output: {exc}", fg=typer.colors.RED)
        raise typer.Exit(code=1)

    try:
        risk_report = _compute_and_write_diff(base_graph, head_graph, out)
    except Exception as e:
        _say(f"Error writing diff output: {e}", fg=typer.colors.RED)
        raise typer.Exit(code=1)

    # Scans of different versions differ where the infrastructure does not.
    problems = mismatches(base_graph.generator, head_graph.generator)
    for problem in problems:
        if require_same_version:
            _say(f"Error: {problem}", fg=typer.colors.RED)
        else:
            _say(f"Warning: {problem}", fg=typer.colors.YELLOW, err=True)
    if problems and require_same_version:
        raise typer.Exit(code=1)

    _say(
        f"Diffed {base} vs {head} and output to {out} "
        f"(risk score={risk_report['summary']['total_score']}, "
        f"max severity={risk_report['summary']['max_severity']})"
    )


@app.command("pr-diff")
def pr_diff(
    out: str = typer.Option(..., "--out", help="Output directory for diff artifacts"),
    repo: str = typer.Option(".", "--repo", help="Path to git repository"),
    base_ref: Optional[str] = typer.Option(
        None, "--base-ref", help="Base git ref (defaults to detected PR base or main)"
    ),
    head_ref: Optional[str] = typer.Option(
        None, "--head-ref", help="Head git ref (defaults to detected PR head or HEAD)"
    ),
    keep_scan_outputs: bool = typer.Option(
        False,
        "--keep-scan-outputs",
        help="Write base/head boundaries.json snapshots under the output directory.",
    ),
    aggregation_label_key: Optional[List[str]] = typer.Option(
        None, "--aggregation-label-key", help=AGGREGATION_LABEL_KEY_HELP
    ),
    kubernetes_provider: Optional[KubernetesProvider] = typer.Option(
        None,
        "--kubernetes-provider",
        help=KUBERNETES_PROVIDER_HELP,
        case_sensitive=False,
    ),
    complete_gateway_class: Optional[List[str]] = typer.Option(
        None, "--complete-gateway-class", help=COMPLETE_GATEWAY_CLASS_HELP
    ),
    exclude: Optional[List[str]] = typer.Option(None, "--exclude", help=EXCLUDE_HELP),
    kubernetes_environment: Optional[List[str]] = typer.Option(
        None, ENVIRONMENT_OPTION, help=KUBERNETES_ENVIRONMENT_HELP
    ),
):
    """Diff PR-style refs directly from git (e.g. main vs HEAD)."""
    if not os.path.exists(repo):
        _say(f"Error: Path {repo} does not exist", fg=typer.colors.RED)
        raise typer.Exit(code=1)

    try:
        if not _is_git_repo(repo):
            raise RuntimeError("Path is not a Git repository")
        resolved_base, resolved_head = _detect_pr_refs(repo, base_ref, head_ref)
        label_keys = named_label_keys(aggregation_label_key or [])
        provider = _provider(kubernetes_provider)
        complete = named_gateway_classes(complete_gateway_class or [])
        # Both sides are read with the same exclusions and environments. An
        # environment that the change adds is empty on the base side.
        exclusions = PathExclusions(exclude or [])
        environments = named_environments(kubernetes_environment or [])
        base_graph, head_graph = (
            _scan_graph(
                repo, ref, label_keys, provider, complete, exclusions, environments
            )
            for ref in (resolved_base, resolved_head)
        )

        if keep_scan_outputs:
            base_out = Path(out) / "base"
            head_out = Path(out) / "head"
            base_out.mkdir(parents=True, exist_ok=True)
            head_out.mkdir(parents=True, exist_ok=True)
            render_json(base_graph, str(base_out))
            render_json(head_graph, str(head_out))

        risk_report = _compute_and_write_diff(base_graph, head_graph, out)
    except Exception as e:
        _say(f"Error running pr-diff: {e}", fg=typer.colors.RED)
        raise typer.Exit(code=1)

    _say(
        f"Diffed {resolved_base} vs {resolved_head} and output to {out} "
        f"(risk score={risk_report['summary']['total_score']}, "
        f"max severity={risk_report['summary']['max_severity']})"
    )


def _policy_input(
    diff_data: Dict[str, Any],
    base_snapshot: Optional[Path],
    head_snapshot: Optional[Path],
) -> Tuple[Diff, Dict[str, Any], Optional[Tuple[BoundaryGraph, BoundaryGraph]]]:
    artifact_diff = read_diff(diff_data)
    if (base_snapshot is None) != (head_snapshot is None):
        raise ValueError("Supply both --base-snapshot and --head-snapshot")
    if base_snapshot is None or head_snapshot is None:
        return artifact_diff, assess_diff_risk(artifact_diff), None

    head_graph = read_graph(head_snapshot)
    base_graph = read_graph(base_snapshot)
    verified_diff = compute_diff(base_graph, head_graph)
    for field in ("added_nodes", "removed_nodes"):
        emitted = {node.id: node for node in getattr(artifact_diff, field)}
        verified = {node.id: node for node in getattr(verified_diff, field)}
        if emitted != verified:
            raise ValueError(f"Diff {field} does not match the supplied snapshots")
    for field in ("added_edges", "removed_edges"):
        emitted = {edge_key(edge) for edge in getattr(artifact_diff, field)}
        verified = {edge_key(edge) for edge in getattr(verified_diff, field)}
        if emitted != verified:
            raise ValueError(f"Diff {field} does not match the supplied snapshots")
    if artifact_diff.moved != verified_diff.moved:
        raise ValueError("Diff moved does not match the supplied snapshots")
    if "coverage" in diff_data and (
        artifact_diff.base_coverage != verified_diff.base_coverage
        or artifact_diff.head_coverage != verified_diff.head_coverage
    ):
        raise ValueError("Diff coverage does not match the supplied snapshots")
    if "snapshot_generators" in diff_data and (
        artifact_diff.base_generator != verified_diff.base_generator
        or artifact_diff.head_generator != verified_diff.head_generator
    ):
        raise ValueError(
            "Diff snapshot_generators does not match the supplied snapshots"
        )
    risk = assess_diff_risk(verified_diff, head_graph=head_graph)
    return verified_diff, risk, (base_graph, head_graph)


def _same_risk(recorded: Any, computed: Dict[str, Any]) -> bool:
    """Whether a risk report read from a file is the one that was computed."""
    return json.dumps(recorded, sort_keys=True) == json.dumps(computed, sort_keys=True)


@app.command()
def explain(
    diff: str = typer.Option(..., "--diff", help="Path to diff.json"),
    base_snapshot: Optional[Path] = typer.Option(
        None, "--base-snapshot", help="Base boundaries.json the diff was computed from"
    ),
    head_snapshot: Optional[Path] = typer.Option(
        None, "--head-snapshot", help="Head boundaries.json the diff was computed from"
    ),
):
    """Explain the diff in risk-oriented terms."""
    if not os.path.exists(diff):
        _say(f"Error: {diff} not found", fg=typer.colors.RED)
        raise typer.Exit(code=1)

    try:
        diff_data = load_object(Path(diff))
        _, risk_report, _ = _policy_input(diff_data, base_snapshot, head_snapshot)
        # A diff file holds only the change. When the scores it records are
        # the ones computed here, nothing outside the change was needed.
        context_missing = head_snapshot is None and not _same_risk(
            diff_data.get("risk"), risk_report
        )
    except (OSError, RecursionError, ValueError) as e:
        _say(f"Error explaining diff: {e}", fg=typer.colors.RED)
        raise typer.Exit(code=1)

    findings = risk_report["findings"]
    _say("Risk-oriented explanation:")
    if findings:
        for finding in findings[:10]:
            severity = str(finding.get("severity", "low")).upper()
            score = finding.get("score", 0)
            reason = f": {finding['reason']}" if finding.get("reason") else ""
            if finding.get("kind") == "edge":
                _say(
                    f"[{severity} score={score}] "
                    f"{finding.get('from_node')} -> {finding.get('to_node')} "
                    f"({finding.get('edge_type')}){reason}"
                )
            elif finding.get("kind") == "node":
                _say(
                    f"[{severity} score={score}] "
                    f"{finding.get('id')} ({finding.get('node_type')}){reason}"
                )
            else:
                _say(f"[{severity} score={score}] {finding.get('id')}{reason}")
    else:
        _say("No risk findings.")
    if context_missing and findings:
        _say(
            "Note: scored from the diff file alone. A privilege, datastore, or "
            "exposure that the change does not touch is not counted, so a score "
            "can be lower than in diff.md. Supply --base-snapshot and "
            "--head-snapshot to score with the head graph."
        )


@app.command()
def policy(
    diff: str = typer.Option(..., "--diff", help="Path to diff.json"),
    policy: str = typer.Option(..., "--policy", help="Path to YAML or Rego policy"),
    base_snapshot: Optional[Path] = typer.Option(
        None, "--base-snapshot", help="Trusted base boundaries.json"
    ),
    head_snapshot: Optional[Path] = typer.Option(
        None, "--head-snapshot", help="Trusted head boundaries.json"
    ),
    report: Optional[Path] = typer.Option(
        None, "--report", help="Write a Markdown decision report"
    ),
):
    """Check diff against policy."""
    if not os.path.exists(diff):
        _say(f"Error: {diff} not found", fg=typer.colors.RED)
        raise typer.Exit(code=1)
    if not os.path.exists(policy):
        _say(f"Error: {policy} not found", fg=typer.colors.RED)
        raise typer.Exit(code=1)

    try:
        if report is not None and report.resolve() in {
            path.resolve()
            for path in (Path(diff), Path(policy), base_snapshot, head_snapshot)
            if path is not None
        }:
            raise ValueError("The policy report cannot overwrite an input path")
        diff_data = load_object(Path(diff))
        diff_obj, risk_report, snapshots = _policy_input(
            diff_data, base_snapshot, head_snapshot
        )
        if "risk" in diff_data and not _same_risk(diff_data["risk"], risk_report):
            # Scores that were computed with the head graph cannot be
            # reproduced from the diff file, so the file is rejected.
            raise ValueError(
                "Risk report does not match the validated diff"
                + (
                    ""
                    if head_snapshot is not None
                    else ". If its scores depend on context outside the change, "
                    "supply --base-snapshot and --head-snapshot"
                )
            )
        diff_data = _diff_payload(diff_obj, risk_report)
    except (OSError, RecursionError, ValueError) as exc:
        _say(f"Error checking policy: {exc}", fg=typer.colors.RED)
        raise typer.Exit(code=1)

    notices: list[dict[str, Any]] = []
    exceptions: list[dict[str, Any]] = []
    rego = policy.endswith(".rego")
    try:
        if rego:
            violations = [
                {
                    "rule": "data.boundarydiff.deny",
                    "message": message,
                    "severity": "high",
                    "score": 0,
                }
                for message in check_policy_opa(diff_data, policy)
            ]
        else:
            violations = check_policy(
                diff_obj,
                policy,
                risk_report=risk_report,
                notices=notices,
                exceptions=exceptions,
                snapshots=snapshots,
            )
        if report is not None:
            report.parent.mkdir(parents=True, exist_ok=True)
            write_review(report, diff_obj, risk_report, violations, notices, exceptions)
    except Exception as e:
        operation = "running OPA policy" if rego else "checking policy"
        _say(f"Error {operation}: {e}", fg=typer.colors.RED)
        raise typer.Exit(code=1)

    # An exception stays visible in every decision it takes part in.
    for item in exceptions:
        _say(exception_line(item), fg=typer.colors.YELLOW)

    if violations:
        for violation in violations:
            severity = str(violation.get("severity", "high")).upper()
            score = int(violation.get("score", 0))
            message = violation.get("message", "Policy violation")
            if rego:
                _say(f"Violation: {message}", fg=typer.colors.RED)
            else:
                _say(
                    f"Violation [{severity} score={score}] {message} (rule {violation['rule']})",
                    fg=typer.colors.RED,
                )
        raise typer.Exit(code=1)

    if rego:
        _say("No policy violations (OPA)", fg=typer.colors.GREEN)
        return

    summary = risk_report.get("summary", {})
    _say(
        "No policy violations "
        f"(risk score={summary.get('total_score', 0)}, "
        f"max severity={summary.get('max_severity', 'low')})",
        fg=typer.colors.GREEN,
    )


def main():
    # On Windows the launcher would otherwise expand every argument before a
    # command reads it: a glob against the working directory, a leading "~",
    # and a reference to an environment variable. An --exclude pattern is
    # matched by the scan below the scan root, and no option takes a list of
    # files, so each argument is taken as written, as on every other system.
    app(windows_expand_args=False)


if __name__ == "__main__":
    main()
