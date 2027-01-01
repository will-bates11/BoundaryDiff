import json
import re
from collections import defaultdict
from html import escape
from pathlib import Path
from typing import TextIO

from boundarydiff.diff.diff import Diff
from boundarydiff.model.boundary import Edge, Node
from boundarydiff.model.coverage import ScanCoverage, listed, new_excluded_inputs
from boundarydiff.model.generator import mismatches, written_by
from boundarydiff.render.files import output_file


def markdown_text(value) -> str:
    """Collapse whitespace and escape a value for inline Markdown output."""
    text = " ".join(str(value).split())
    return re.sub(r"([\\`*_\[\]|])", r"\\\1", escape(text, quote=False))


def coverage_summary(report: ScanCoverage | None) -> str:
    if report is None:
        return "unavailable"
    counts = f"{len(report.inputs)} inputs, {len(report.gaps)} gaps"
    if report.unmodeled_resources:
        noun = "resource" if report.unmodeled_resources == 1 else "resources"
        counts += f", {report.unmodeled_resources} {noun} not modeled"
    if report.excluded:
        noun = "path" if len(report.excluded) == 1 else "paths"
        counts += f", {len(report.excluded)} {noun} excluded"
    return f"{report.status} ({counts})"


def exception_line(item: dict) -> str:
    """One line for an exception of a policy that has something to say about the diff."""
    if item["status"] == "expired":
        return (
            f"Exception expired on {item['expires']}, not applied: "
            f"{item['subject']}: {item['reason']}"
        )
    if item["status"] == "needs_scope":
        return (
            f"Exception not applied, it names no scope ({', '.join(item['scopes'])}): "
            f"{item['subject']}: {item['reason']}"
        )
    if item["status"] == "not_found":
        return (
            "Exception names nothing in either snapshot: "
            f"{item['subject']}: {item['reason']}"
        )
    until = f", expires {item['expires']}" if item["expires"] else ""
    return f"Exception applied: {item['subject']}{until}: {item['reason']}"


def _identifier(value: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_.-]+", value):
        return f"`{value}`"
    return markdown_text(value)


def _identity(item: Node | Edge) -> str:
    if isinstance(item, Node):
        return (
            f"{item.type.value} {markdown_text(item.name)} ({markdown_text(item.id)})"
        )
    return f"{markdown_text(item.from_node)} -> {markdown_text(item.to_node)} ({item.type.value})"


def _describe(item: Node | Edge) -> str:
    label = _identity(item)
    return (
        f"{label}: {markdown_text(item.reason)}"
        if isinstance(item, Edge) and item.reason
        else label
    )


def _details(file: TextIO, item: Node | Edge, indent: str) -> None:
    if isinstance(item, Edge) and item.exposure:
        file.write(
            f"{indent}- Exposure: {item.exposure.state.value} ({markdown_text(item.exposure.basis)})\n"
        )
    if isinstance(item, Edge) and item.admits:
        file.write(f"{indent}- Admits: {item.admits.value}\n")
    if isinstance(item, Edge):
        for restriction in item.restrictions:
            file.write(f"{indent}- Restriction: {markdown_text(restriction)}\n")
    if isinstance(item, Node) and item.metadata:
        if isinstance(rules := item.metadata.get("rules"), list):
            for rule in rules:
                if not isinstance(rule, dict):
                    continue
                keys = (
                    "apiGroups",
                    "resources",
                    "resourceNames",
                    "verbs",
                    "nonResourceURLs",
                )
                details = ", ".join(
                    f"{key}={markdown_text(rule[key])}" for key in keys if key in rule
                )
                if details:
                    file.write(f"{indent}- Permission: {details}\n")
        if isinstance(isolation := item.metadata.get("network_isolation"), dict):
            states = ", ".join(
                f"{direction} {markdown_text(isolation.get(direction, 'unknown'))}"
                for direction in ("ingress", "egress")
            )
            file.write(f"{indent}- Network isolation: {states}\n")
        if item.metadata.get("host_network"):
            file.write(
                f"{indent}- Host network: pods share the network of their node\n"
            )
        if reached := item.metadata.get("host_access"):
            shown = (
                ", ".join(map(markdown_text, reached))
                if isinstance(reached, list)
                else markdown_text(reached)
            )
            file.write(f"{indent}- Host access: {shown}\n")
        if "pod_security" in item.metadata:
            level = markdown_text(item.metadata["pod_security"])
            file.write(f"{indent}- Enforced Pod Security level: {level}\n")
        if labels := item.metadata.get("aggregation_labels"):
            shown = (
                ", ".join(
                    f"{markdown_text(key)}={markdown_text(value)}"
                    for key, value in sorted(labels.items(), key=str)
                )
                if isinstance(labels, dict)
                else markdown_text(json.dumps(labels, sort_keys=True, default=str))
            )
            file.write(f"{indent}- Aggregation labels: {shown}\n")
        if "aggregation_rule" in item.metadata:
            rule = json.dumps(
                item.metadata["aggregation_rule"], sort_keys=True, default=str
            )
            file.write(f"{indent}- Aggregation rule: {markdown_text(rule)}\n")
        if "policy_statements" in item.metadata:
            statements = item.metadata["policy_statements"]
            # A document can hold one statement without a list around it.
            for statement in (
                statements if isinstance(statements, list) else [statements]
            ):
                shown = json.dumps(statement, sort_keys=True, default=str)
                file.write(f"{indent}- Statement: {markdown_text(shown)}\n")
        if isinstance(privileges := item.metadata.get("privileges"), list):
            file.write(
                f"{indent}- Privileges: "
                + ", ".join(markdown_text(flag) for flag in privileges)
                + "\n"
            )
        if "public_access_block" in item.metadata:
            block = json.dumps(
                item.metadata["public_access_block"], sort_keys=True, default=str
            )
            file.write(f"{indent}- Public access block: {markdown_text(block)}\n")
        for key in (
            "declared_scheme",
            "policy_sha256",
            "acl_sha256",
            "permissions_boundary",
            "permissions_boundary_policy",
            "unmodeled_policies_sha256",
        ):
            if key in item.metadata:
                file.write(f"{indent}- {key}: {markdown_text(item.metadata[key])}\n")
    for evidence in item.evidence:
        where = markdown_text(evidence.file)
        if evidence.line_range:
            where += ":" + markdown_text(evidence.line_range)
        resource = (
            f" ({markdown_text(evidence.resource_name)})"
            if evidence.resource_name
            else ""
        )
        file.write(f"{indent}- Source: {where}{resource}\n")
    if not item.evidence:
        file.write(f"{indent}- Source: unavailable\n")


def _change_groups(before: list, after: list, key):
    old = defaultdict(list)
    new = defaultdict(list)
    for item in before:
        old[key(item)].append(item)
    for item in after:
        new[key(item)].append(item)
    for name in dict.fromkeys([*old, *new]):
        if len(old[name]) == len(new[name]) == 1:
            yield old[name][0], new[name][0]
        else:
            yield from ((item, None) for item in old[name])
            yield from ((None, item) for item in new[name])


def _write_changes(file: TextIO, title: str, groups) -> None:
    file.write(f"\n## {title}\n\n")
    for before, after in groups:
        if before is not None and after is not None:
            file.write(f"- Modified {_identity(after)}\n")
        else:
            file.write("- Added\n" if after is not None else "- Removed\n")
        for side, item in (("Before", before), ("After", after)):
            if item is None:
                file.write(f"  - {side}: none\n")
            else:
                file.write(f"  - {side}: {_describe(item)}\n")
                _details(file, item, "    ")


def write_review(
    path: Path,
    diff: Diff,
    risk: dict,
    violations: list[dict] | None = None,
    notices: list[dict] | None = None,
    exceptions: list[dict] | None = None,
) -> None:
    with output_file(path) as file:
        file.write(
            "# Boundary Diff\n\n"
            if violations is None
            else "# Boundary Policy Review\n\n"
        )
        if violations is not None:
            file.write("## Policy Decision\n\n")
            file.write("Blocked.\n\n" if violations else "Passed.\n\n")
            for label, decisions in (("Block", violations), ("Warning", notices or [])):
                for decision in decisions:
                    file.write(
                        f"- {label}, rule {_identifier(decision['rule'])}: {markdown_text(decision['message'])}\n"
                    )
                    for item in decision.get("context", {}).get("evidence", []):
                        where = markdown_text(item["file"])
                        if item.get("line_range"):
                            where += ":" + markdown_text(item["line_range"])
                        resource = (
                            f" ({markdown_text(item['resource_name'])})"
                            if item.get("resource_name")
                            else ""
                        )
                        file.write(f"  - Source: {where}{resource}\n")
                    for finding in decision.get("context", {}).get("findings", []):
                        file.write(
                            f"  - Finding: {markdown_text(finding['id'])} ({markdown_text(finding['severity'])})\n"
                        )
            if exceptions:
                file.write("\n## Exceptions\n\n")
                for item in exceptions:
                    subject = markdown_text(item["subject"])
                    reason = markdown_text(item["reason"])
                    if item["status"] == "expired":
                        file.write(
                            f"- Expired on {item['expires']}, not applied: {subject}: {reason}\n"
                        )
                    elif item["status"] == "needs_scope":
                        scopes = markdown_text(", ".join(item["scopes"]))
                        file.write(
                            f"- Not applied, it names no scope ({scopes}): {subject}: {reason}\n"
                        )
                    elif item["status"] == "not_found":
                        file.write(
                            f"- Names nothing in either snapshot: {subject}: {reason}\n"
                        )
                    else:
                        until = (
                            f", expires {item['expires']}" if item["expires"] else ""
                        )
                        file.write(f"- Applied: {subject}{until}: {reason}\n")
                file.write("\n")

        summary = risk["summary"]
        file.write("## Risk Summary\n\n")
        file.write(f"- Total risk score: {summary['total_score']}\n")
        file.write(f"- Max severity: {summary['max_severity']}\n")
        file.write(f"- Findings: {summary['added_findings']}\n")
        counts = summary["counts"]
        file.write(
            "- Severity counts: "
            + ", ".join(
                f"{label}={counts[label]}"
                for label in ("critical", "high", "medium", "low")
            )
            + "\n"
        )

        file.write("\n## Scan Coverage\n\n")
        for side, report, generator in (
            ("Base", diff.base_coverage, diff.base_generator),
            ("Head", diff.head_coverage, diff.head_generator),
        ):
            file.write(f"- {side}: {coverage_summary(report)}\n")
            file.write(f"  - Written by: {markdown_text(written_by(generator))}\n")
            if report is not None:
                if report.origins:
                    file.write(
                        "  - Input origin: "
                        + ", ".join(map(markdown_text, report.origins))
                        + "\n"
                    )
                if report.excluded:
                    file.write(
                        "  - Excluded from the scan: "
                        + ", ".join(map(markdown_text, report.excluded))
                        + "\n"
                    )
                added = side == "Head" and new_excluded_inputs(
                    diff.base_coverage, diff.head_coverage
                )
                if added:
                    file.write(
                        "  - New under an excluded path: "
                        + listed([markdown_text(name) for name in added], 20)
                        + "\n"
                    )
                for gap in report.gaps:
                    file.write(
                        f"  - {_identifier(gap.code)} in {markdown_text(gap.file)} ({markdown_text(gap.resource)}): {markdown_text(gap.message)}\n"
                    )
        for message in mismatches(diff.base_generator, diff.head_generator):
            file.write(
                f"- Warning: {markdown_text(message)}. A difference between "
                "versions can appear as a change.\n"
            )

        if diff.moved:
            file.write("\n## Renamed Resources\n\n")
            pairs = {(item.from_address, item.to_address) for item in diff.moved}
            for old, new in sorted(pairs):
                file.write(f"- {markdown_text(old)} is now {markdown_text(new)}\n")

        _write_changes(
            file,
            "Node Changes",
            _change_groups(diff.removed_nodes, diff.added_nodes, lambda node: node.id),
        )
        _write_changes(
            file,
            "Relationship Changes",
            _change_groups(
                diff.removed_edges,
                diff.added_edges,
                lambda edge: (edge.from_node, edge.to_node, edge.type),
            ),
        )

        file.write("\n## Risk Findings\n\n")
        for finding in risk["findings"]:
            severity = str(finding["severity"]).upper()
            reason = finding.get("reason")
            file.write(
                f"- [{severity} score={finding['score']}] {markdown_text(finding['id'])}"
                + (f": {markdown_text(reason)}" if reason else "")
                + "\n"
            )
            signals = finding.get("signals")
            if isinstance(signals, list) and signals:
                file.write(
                    "  - Signals: "
                    + ", ".join(markdown_text(signal) for signal in signals)
                    + "\n"
                )
