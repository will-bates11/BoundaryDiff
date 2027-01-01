import datetime
import re
import warnings
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Tuple

import yaml

from boundarydiff.diff.diff import Diff, edge_key, narrowed_edges
from boundarydiff.diff.risk import (
    ISOLATION_LOSS_SCORE,
    PUBLIC_NODES,
    SEVERITY_RANK,
    assess_diff_risk,
    changed_gaps_finding,
    compare_severity,
    excluded_inputs_finding,
    gap_record,
    isolation_namespace,
    isolation_state,
    lost_isolation,
    matches_marker,
)
from boundarydiff.model.boundary import Admits, BoundaryGraph, EdgeType, ExposureState
from boundarydiff.model.coverage import (
    CoverageGap,
    changed_gaps,
    listed,
    new_excluded_inputs,
    new_gaps,
)
from boundarydiff.model.generator import mismatches
from boundarydiff.model.text import terminal_text

EDGE_TYPES = {edge_type.value for edge_type in EdgeType}

DEFAULT_INGRESS_EDGE_TYPES = ["calls", "crosses_boundary"]
RESTRICTED = (Admits.ADDRESSES, Admits.PRINCIPALS)


RULE_FIELDS = {
    "require_complete_coverage": set(),
    "require_same_version": set(),
    "no_new_excluded_inputs": set(),
    "no_new_coverage_gaps": {"changed"},
    "no_new_public_ingress": {
        "public_markers",
        "edge_types",
        "unknown_exposure",
        "restricted_access",
    },
    "require_network_isolation": {"directions", "namespaces"},
    "max_total_risk_score": {"threshold", "severity"},
    "block_severity_at_or_above": {"severity"},
    "max_findings_at_or_above": {"count", "severity"},
}


# What a rule does with a relationship that a setting of it names. A YAML
# value that is no string, such as a list, is none of them.
HANDLINGS = ("block", "warn", "allow")

RELATIONSHIP_FIELDS = ("from_node", "to_node", "type")
# What an exception can name: exactly one of these sets of fields.
GAP_FIELDS = ("gap", "file", "resource")
EXCEPTION_FORMS = (
    ["node"],
    list(RELATIONSHIP_FIELDS),
    ["excluded_input"],
    list(GAP_FIELDS),
)
EXCEPTION_FIELDS = {
    *(field for form in EXCEPTION_FORMS for field in form),
    "reason",
    "expires",
    "scope",
}
# Where an RBAC binding grants its role, as in to_boundary of a relationship.
SCOPE = re.compile(r"cluster|namespace:[^\s:]+")
SCOPE_FORMS = "cluster or namespace:<name>"
ISO_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


@dataclass(frozen=True)
class PolicyException:
    """A reviewed exception: one node, one relationship by its nodes and type,
    one file under an excluded path, or one coverage gap by its code, file,
    and resource.

    It names what is accepted and not one state of it, so while it applies
    every change to that node or relationship passes. That is why it has to
    say why, can say until when, and is reported whenever it is used. A
    relationship that grants a role in one namespace or in the whole cluster
    is accepted for the scope that the exception names and for no other.
    """

    node: str | None
    relationship: Tuple[str, str, str] | None
    excluded_input: str | None
    reason: str
    expires: datetime.date | None
    scope: str | None = None
    gap: Tuple[str, str, str] | None = None

    @property
    def kind(self) -> str:
        if self.gap is not None:
            return "gap"
        if self.excluded_input is not None:
            return "excluded_input"
        return "node" if self.relationship is None else "relationship"

    @property
    def subject(self) -> str:
        if self.gap is not None:
            return CoverageGap(*self.gap, "").place
        if self.relationship is None:
            return str(self.excluded_input or self.node)
        source, target, edge_type = self.relationship
        scope = f", {self.scope}" if self.scope else ""
        return f"{source} -> {target} ({edge_type}{scope})"

    def record(self, status: str) -> Dict[str, Any]:
        return {
            "status": status,
            "kind": self.kind,
            "subject": self.subject,
            "reason": self.reason,
            "expires": None if self.expires is None else self.expires.isoformat(),
        }


class _PolicyLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        self.flatten_mapping(node)
        keys = [self.construct_object(key, deep=deep) for key, _ in node.value]
        if not all(isinstance(key, str) for key in keys) or len(set(keys)) != len(keys):
            raise ValueError("Policy mappings require unique string keys")
        return super().construct_mapping(node, deep)


# A date stays the text that was written, so one that does not exist, such as
# 2027-02-30, is refused by the check of the field that holds it and not by
# the YAML reader with an error that names no field.
_PolicyLoader.add_constructor(
    "tag:yaml.org,2002:timestamp",
    lambda loader, node: loader.construct_scalar(node),
)


def _expiry(value: Any, index: int) -> datetime.date:
    if isinstance(value, str) and ISO_DATE.fullmatch(value):
        try:
            return datetime.date.fromisoformat(value)
        except ValueError:
            pass
    raise ValueError(f"Exception {index} expires must be a date, as in 2027-06-30")


def _read_exceptions(entries: Any) -> List[PolicyException]:
    if not isinstance(entries, list):
        raise ValueError("Policy exceptions must be a list")
    exceptions: List[PolicyException] = []
    seen: Dict[Any, int] = {}
    for index, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            raise ValueError(f"Exception {index} must be a mapping")
        if set(entry) - EXCEPTION_FIELDS:
            raise ValueError(f"Exception {index} has unknown settings")
        named = [key for form in EXCEPTION_FORMS for key in form if key in entry]
        if named not in EXCEPTION_FORMS:
            raise ValueError(
                f"Exception {index} must name a node, or a relationship by "
                "from_node, to_node, and type, or a file by excluded_input, or "
                "a coverage gap by gap, file, and resource"
            )
        for key in named:
            value = entry[key]
            if key == "type":
                if not isinstance(value, str) or value not in EDGE_TYPES:
                    raise ValueError(
                        f"Exception {index} includes an unsupported edge type"
                    )
            elif not isinstance(value, str) or not value.strip():
                raise ValueError(f"Exception {index} {key} must be nonempty text")
        reason = entry.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(f"Exception {index} requires a reason")
        expires = _expiry(entry["expires"], index) if "expires" in entry else None
        relationship = (
            None
            if "type" not in entry
            else (entry["from_node"], entry["to_node"], entry["type"])
        )
        scope = entry.get("scope")
        if "scope" in entry:
            if relationship is None:
                raise ValueError(f"Exception {index} scope applies to a relationship")
            if not isinstance(scope, str) or not SCOPE.fullmatch(scope):
                raise ValueError(f"Exception {index} scope must be {SCOPE_FORMS}")
        # One entry for one thing, so that what is reported as applied is the
        # reason and the expiry that decided.
        key = (*((field, entry[field]) for field in named), ("scope", scope))
        if key in seen:
            raise ValueError(f"Exception {index} repeats exception {seen[key]}")
        seen[key] = index
        exceptions.append(
            PolicyException(
                entry.get("node"),
                relationship,
                entry.get("excluded_input"),
                " ".join(reason.split()),
                expires,
                scope,
                (
                    (entry["gap"], entry["file"], entry["resource"])
                    if "gap" in entry
                    else None
                ),
            )
        )
    return exceptions


def _read_policy(
    policy_path: str,
) -> Tuple[List[Dict[str, Any]], List[PolicyException]]:
    try:
        with open(policy_path, "rb") as file:
            raw = file.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError("Policy exceeds 1 MiB")
        policy = yaml.load(raw, Loader=_PolicyLoader)
    except yaml.YAMLError as exc:
        raise ValueError("Invalid YAML policy") from exc
    if (
        not isinstance(policy, dict)
        or "rules" not in policy
        or set(policy) - {"rules", "exceptions"}
    ):
        raise ValueError(
            "Policy must be a mapping with a rules list and an optional "
            "exceptions list"
        )
    rules = policy["rules"]
    if not isinstance(rules, list) or not rules:
        raise ValueError("Policy must contain at least one rule")

    for index, rule in enumerate(rules, 1):
        rule_type = rule.get("type") if isinstance(rule, dict) else None
        if not isinstance(rule_type, str) or rule_type not in RULE_FIELDS:
            raise ValueError(f"Rule {index} has an unknown type")
        if set(rule) - RULE_FIELDS[rule_type] - {"type", "description"}:
            raise ValueError(f"Rule {index} has unknown settings")
        if "description" in rule and not isinstance(rule["description"], str):
            raise ValueError(f"Rule {index} description must be text")
        if "severity" in rule and (
            not isinstance(rule["severity"], str)
            or rule["severity"].lower() not in SEVERITY_RANK
        ):
            raise ValueError(f"Rule {index} has an invalid severity")
        required_number = {
            "max_total_risk_score": "threshold",
            "max_findings_at_or_above": "count",
        }
        if rule_type in required_number:
            key = required_number[rule_type]
            number = rule.get(key)
            if type(number) is not int or number < 0:
                raise ValueError(f"Rule {index} {key} must be a non-negative integer")
        for key in ("unknown_exposure", "restricted_access"):
            if key in rule and rule[key] not in HANDLINGS:
                raise ValueError(f"Rule {index} {key} must be block, warn, or allow")
        if rule.get("changed", "allow") not in ("block", "allow"):
            raise ValueError(f"Rule {index} changed must be block or allow")
        for key in ("edge_types", "public_markers", "directions", "namespaces"):
            if key not in rule:
                continue
            items = _list_setting(rule[key])
            if not items or any(
                not isinstance(item, str) or not item.strip() for item in items
            ):
                raise ValueError(f"Rule {index} {key} must have nonempty text values")
            if key == "edge_types" and any(item not in EDGE_TYPES for item in items):
                raise ValueError(f"Rule {index} includes an unsupported edge type")
            if key == "directions" and any(
                item not in ISOLATION_LOSS_SCORE for item in items
            ):
                raise ValueError(f"Rule {index} directions must be ingress or egress")
    exceptions = (
        _read_exceptions(policy["exceptions"]) if "exceptions" in policy else []
    )
    return rules, exceptions


def _list_setting(value: Any) -> List[str]:
    return value if isinstance(value, list) else [value]


def _violation(
    rule: str,
    message: str,
    severity: str,
    score: int = 0,
    context: Dict[str, Any] = None,
) -> Dict[str, Any]:
    return {
        "rule": rule,
        "message": message,
        "severity": severity.lower(),
        "score": int(score),
        "context": context or {},
    }


def _missing_namespaces(
    rule: Dict[str, Any], snapshots: Tuple[BoundaryGraph, BoundaryGraph] | None
) -> List[str]:
    """The namespaces that a rule names and that no snapshot has a workload in."""
    if snapshots is None or "namespaces" not in rule:
        return []
    held = {isolation_namespace(node) for graph in snapshots for node in graph.nodes}
    named = dict.fromkeys(_list_setting(rule["namespaces"]))
    return [name for name in named if name not in held]


def _in_a_snapshot(
    exception: PolicyException, snapshots: Tuple[BoundaryGraph, BoundaryGraph]
) -> bool:
    """Whether a snapshot holds, or may hold, what an exception names.

    A snapshot without coverage, or of a version that did not record the
    files under its excluded paths, does not say that something is absent.
    """
    if exception.excluded_input is not None:
        return any(
            graph.coverage is None
            or graph.coverage.excluded_inputs is None
            or exception.excluded_input in graph.coverage.excluded_inputs
            for graph in snapshots
        )
    if exception.gap is not None:
        return any(
            graph.coverage is None
            or any(gap.key == exception.gap for gap in graph.coverage.gaps)
            for graph in snapshots
        )
    if exception.relationship is None:
        return any(
            node.id == exception.node for graph in snapshots for node in graph.nodes
        )
    return any(
        (edge.from_node, edge.to_node, edge.type.value) == exception.relationship
        and exception.scope in (None, edge.to_boundary)
        for graph in snapshots
        for edge in graph.edges
    )


def check_policy(
    diff: Diff,
    policy_path: str,
    risk_report: Dict[str, Any] = None,
    *,
    notices: list[dict[str, Any]] | None = None,
    exceptions: list[dict[str, Any]] | None = None,
    today: datetime.date | None = None,
    snapshots: Tuple[BoundaryGraph, BoundaryGraph] | None = None,
) -> List[Dict[str, Any]]:
    """Check a diff against a YAML policy and return what it blocks.

    notices collects what a rule warns about. exceptions collects the
    exceptions of the policy that name something in the diff, each marked
    applied or expired. today is the day an expiry is compared with, the
    current day in UTC when it is not given.

    snapshots are the two graphs that the diff compares. With them, a
    namespace or an exception that names nothing in either one is reported,
    in notices and in exceptions. The diff holds only what changed, so without
    them it cannot be told from what the change does not touch.
    """
    rules, declared = _read_policy(policy_path)

    risk = risk_report or assess_diff_risk(diff)
    risk_summary = risk.get("summary", {})
    findings = risk.get("findings", [])

    day = today or datetime.datetime.now(datetime.timezone.utc).date()
    # The scopes of the relationships that the change adds, None for one that
    # has no scope.
    added_edges: Dict[Tuple[str, str, str], set[str | None]] = {}
    for edge in diff.added_edges:
        added_edges.setdefault(
            (edge.from_node, edge.to_node, edge.type.value), set()
        ).add(edge.to_boundary)
    # A policy that no longer holds for a role has a finding like a new one.
    for finding in findings:
        if finding.get("kind") == "edge" and finding.get("change") == "removed":
            ends = (finding["from_node"], finding["to_node"], finding["edge_type"])
            added_edges.setdefault(ends, set()).add(None)
    # A network policy that is gone has a finding like a node of the head.
    changed_nodes = {node.id for node in diff.added_nodes} | {
        finding.get("id")
        for finding in findings
        if finding.get("kind") == "node" and finding.get("change") == "removed"
    }
    new_files = new_excluded_inputs(diff.base_coverage, diff.head_coverage)
    reviewed_files: set[str] = set()
    added_gaps = new_gaps(diff.base_coverage, diff.head_coverage)
    modified_gaps = changed_gaps(diff.base_coverage, diff.head_coverage)
    open_gaps = {gap.key for gap in (*added_gaps, *modified_gaps)}
    reviewed_gaps: set[Tuple[str, str, str]] = set()
    excepted_edges: set[Tuple[str, str, str, str | None]] = set()
    excepted_nodes: set[str] = set()
    for exception in declared:
        if exception.excluded_input is not None:
            met = exception.excluded_input in new_files
        elif exception.gap is not None:
            met = exception.gap in open_gaps
        elif exception.relationship is None:
            met = exception.node in changed_nodes
        else:
            scopes = added_edges.get(exception.relationship, set())
            met = exception.scope in scopes
            if not met and scopes and exception.scope is None:
                # Accepting a grant wherever it is made would accept one for
                # the whole cluster with a review of one namespace.
                if exceptions is not None:
                    exceptions.append(
                        exception.record("needs_scope")
                        | {"scopes": sorted(filter(None, scopes))}
                    )
        if not met:
            if (
                exceptions is not None
                and snapshots is not None
                and not _in_a_snapshot(exception, snapshots)
            ):
                exceptions.append(exception.record("not_found"))
            # Any other removal is not evaluated, and an exception for something the
            # change does not touch has nothing to say about this decision.
            continue
        # An exception applies through the day it names.
        expired = exception.expires is not None and day > exception.expires
        if expired:
            pass
        elif exception.excluded_input is not None:
            reviewed_files.add(exception.excluded_input)
        elif exception.gap is not None:
            reviewed_gaps.add(exception.gap)
        elif exception.relationship is None:
            excepted_nodes.add(str(exception.node))
        else:
            excepted_edges.add((*exception.relationship, exception.scope))
        if exceptions is not None:
            exceptions.append(exception.record("expired" if expired else "applied"))

    def set_aside(finding: Dict[str, Any]) -> bool:
        if finding.get("kind") == "edge":
            return (
                finding.get("from_node"),
                finding.get("to_node"),
                finding.get("edge_type"),
                finding.get("to_boundary"),
            ) in excepted_edges
        if finding.get("kind") == "inputs":
            return excluded_inputs_finding(diff, reviewed_files) is None
        if finding.get("kind") == "coverage":
            return changed_gaps_finding(diff, reviewed_gaps) is None
        return finding.get("kind") == "node" and finding.get("id") in excepted_nodes

    # The findings the score and severity rules count. An excepted node or
    # relationship is not evaluated by any rule, so its finding is not here.
    # The finding for excluded files is, for as long as one was not reviewed.
    excepted_score = sum(
        int(finding.get("score", 0)) for finding in findings if set_aside(finding)
    )

    def remaining(finding: Dict[str, Any]) -> Dict[str, Any]:
        """A finding without what was reviewed."""
        if reviewed_files and finding.get("kind") == "inputs":
            return excluded_inputs_finding(diff, reviewed_files) or finding
        if reviewed_gaps and finding.get("kind") == "coverage":
            return changed_gaps_finding(diff, reviewed_gaps) or finding
        return finding

    findings = [remaining(finding) for finding in findings if not set_aside(finding)]

    risk_by_edge = {}
    for finding in findings:
        if finding.get("kind") != "edge":
            continue
        finding_key = (
            finding.get("from_node"),
            finding.get("to_node"),
            finding.get("edge_type"),
            finding.get("reason"),
        )
        risk_by_edge[finding_key] = finding

    violations: List[Dict[str, Any]] = []
    for rule in rules:
        rule_type = rule.get("type")

        if rule_type == "no_new_public_ingress":
            # Names decide nothing unless the rule asks for it.
            markers = _list_setting(rule.get("public_markers", []))
            ingress_edge_types = set(
                _list_setting(rule.get("edge_types", DEFAULT_INGRESS_EDGE_TYPES))
            )

            narrowed = narrowed_edges(diff)
            for edge in diff.added_edges:
                if edge.type.value not in ingress_edge_types:
                    continue
                if edge_key(edge) in narrowed:
                    # The base lets through all that this one does.
                    continue
                if (
                    edge.from_node,
                    edge.to_node,
                    edge.type.value,
                    edge.to_boundary,
                ) in excepted_edges:
                    continue
                context = {
                    "from_node": edge.from_node,
                    "to_node": edge.to_node,
                    "evidence": [asdict(item) for item in edge.evidence],
                }
                if edge.exposure is not None:
                    state = edge.exposure.state
                    if state == ExposureState.UNKNOWN:
                        handling = rule.get("unknown_exposure", "block")
                        message = (
                            f"Unknown ingress exposure: {edge.from_node} -> {edge.to_node} "
                            f"({edge.exposure.basis})"
                        )
                        if handling == "block":
                            violations.append(
                                _violation(rule_type, message, "high", 7, context)
                            )
                        elif handling == "warn":
                            if notices is not None:
                                notices.append(
                                    _violation(rule_type, message, "medium", 0, context)
                                )
                            warnings.warn(terminal_text(message), stacklevel=2)
                    if state != ExposureState.PUBLIC:
                        continue
                elif edge.from_node not in PUBLIC_NODES and not matches_marker(
                    edge.from_node, markers
                ):
                    continue
                message = f"New public ingress: {edge.from_node} -> {edge.to_node}"
                if edge.admits in RESTRICTED:
                    # The endpoint is public and its access policy does not
                    # let everyone in.
                    handling = rule.get("restricted_access", "block")
                    message += f" (admits {edge.admits.value} alone)"
                    if handling == "warn":
                        message = "Restricted" + message.removeprefix("New")
                        if notices is not None:
                            notices.append(
                                _violation(rule_type, message, "medium", 0, context)
                            )
                        warnings.warn(terminal_text(message), stacklevel=2)
                    if handling != "block":
                        continue
                finding = risk_by_edge.get(
                    (edge.from_node, edge.to_node, edge.type.value, edge.reason), {}
                )
                severity = finding.get("severity", "high")
                score = int(finding.get("score", 7))
                violations.append(
                    _violation(
                        rule="no_new_public_ingress",
                        message=message,
                        severity=severity,
                        score=score,
                        context=context,
                    )
                )

        elif rule_type == "require_network_isolation":
            wanted = _list_setting(rule.get("directions", list(ISOLATION_LOSS_SCORE)))
            namespaces = (
                set(_list_setting(rule["namespaces"])) if "namespaces" in rule else None
            )
            for name in _missing_namespaces(rule, snapshots):
                message = (
                    "Neither snapshot has a Kubernetes workload in the namespace "
                    f"{name}, so {rule_type} checks nothing there"
                )
                if notices is not None:
                    notices.append(_violation(rule_type, message, "low"))
                warnings.warn(terminal_text(message), stacklevel=2)
            before = {node.id: node for node in diff.removed_nodes}
            for node in diff.added_nodes:
                namespace = isolation_namespace(node)
                if namespace is None or (
                    namespaces is not None and namespace not in namespaces
                ):
                    continue
                if node.id in excepted_nodes:
                    continue
                previous = before.get(node.id)
                lost = {direction for direction, _ in lost_isolation(previous, node)}
                # A workload that was open before the change is not this
                # change's doing. A new one has to be isolated, and an
                # existing one must not lose isolation.
                missing = [
                    (direction, isolation_state(node, direction))
                    for direction in ISOLATION_LOSS_SCORE
                    if direction in wanted
                    and isolation_state(node, direction) != "isolated"
                    and (previous is None or direction in lost)
                ]
                if not missing:
                    continue
                states = ", ".join(
                    f"{direction} {state}" for direction, state in missing
                )
                ingress = any(direction == "ingress" for direction, _ in missing)
                violations.append(
                    _violation(
                        rule_type,
                        f"Workload without NetworkPolicy isolation: {node.id} ({states})",
                        "high" if ingress else "medium",
                        7 if ingress else 4,
                        {
                            "node": node.id,
                            "network_isolation": {
                                direction: isolation_state(node, direction)
                                for direction in ISOLATION_LOSS_SCORE
                            },
                            "evidence": [asdict(item) for item in node.evidence],
                        },
                    )
                )

        elif rule_type == "require_same_version":
            # Scans of different versions differ where the infrastructure
            # does not, so the diff is not one to decide on.
            for message in mismatches(diff.base_generator, diff.head_generator):
                violations.append(_violation(rule_type, message, "high", 7))

        elif rule_type == "require_complete_coverage":
            for side, report in (
                ("base", diff.base_coverage),
                ("head", diff.head_coverage),
            ):
                if report is None:
                    violations.append(
                        _violation(
                            rule_type,
                            f"Scan coverage unavailable for {side}",
                            "high",
                            7,
                        )
                    )
                    continue
                for gap in report.gaps:
                    violations.append(
                        _violation(
                            rule_type,
                            f"Incomplete {side} scan: {gap.code} in {gap.file} ({gap.resource}): {gap.message}",
                            "high",
                            7,
                            {
                                "side": side,
                                "code": gap.code,
                                "file": gap.file,
                                "evidence": [
                                    {"file": gap.file, "resource_name": gap.resource}
                                ],
                            },
                        )
                    )

        elif rule_type == "no_new_excluded_inputs":
            # A side that does not say what it excluded could hide what is
            # new, so it blocks as a new file does.
            for side, report in (
                ("base", diff.base_coverage),
                ("head", diff.head_coverage),
            ):
                if report is None:
                    message = f"Scan coverage unavailable for {side}"
                elif report.excluded_inputs is None:
                    message = (
                        f"The {side} scan does not record the files under "
                        "its excluded paths"
                    )
                else:
                    continue
                violations.append(_violation(rule_type, message, "high", 7))
            added = [name for name in new_files if name not in reviewed_files]
            if added:
                count = "1 file is" if len(added) == 1 else f"{len(added)} files are"
                violations.append(
                    _violation(
                        rule_type,
                        f"{count} new under an excluded path: {listed(added)}",
                        "high",
                        7,
                        {
                            "excluded_inputs": added,
                            "evidence": [{"file": name} for name in added],
                        },
                    )
                )

        elif rule_type == "no_new_coverage_gaps":
            for side, report in (
                ("base", diff.base_coverage),
                ("head", diff.head_coverage),
            ):
                if report is None:
                    message = f"Scan coverage unavailable for {side}"
                    violations.append(_violation(rule_type, message, "high", 7))
            for gaps, one, several in (
                (added_gaps, "coverage gap is new", "coverage gaps are new"),
                (
                    modified_gaps if rule.get("changed") == "block" else (),
                    "coverage gap has a change behind it",
                    "coverage gaps have a change behind them",
                ),
            ):
                left = [gap for gap in gaps if gap.key not in reviewed_gaps]
                if not left:
                    continue
                count = f"{len(left)} {one if len(left) == 1 else several}"
                violations.append(
                    _violation(
                        rule_type,
                        f"{count}: {listed([gap.place for gap in left])}",
                        "high",
                        7,
                        {
                            "gaps": [gap_record(gap) for gap in left],
                            "evidence": [
                                {"file": gap.file, "resource_name": gap.resource}
                                for gap in left
                            ],
                        },
                    )
                )

        elif rule_type == "max_total_risk_score":
            threshold = int(rule.get("threshold", 0))
            total_score = int(risk_summary.get("total_score", 0)) - excepted_score
            if total_score > threshold:
                violations.append(
                    _violation(
                        rule="max_total_risk_score",
                        message=f"Total risk score {total_score} exceeds threshold {threshold}",
                        severity=rule.get("severity", "high"),
                        score=total_score,
                        context={"threshold": threshold, "findings": findings},
                    )
                )

        elif rule_type == "block_severity_at_or_above":
            threshold = str(rule.get("severity", "high")).lower()
            matched = [
                finding
                for finding in findings
                if compare_severity(finding.get("severity", "low"), threshold) >= 0
            ]
            if matched:
                max_score = max(int(finding.get("score", 0)) for finding in matched)
                violations.append(
                    _violation(
                        rule="block_severity_at_or_above",
                        message=f"Detected {len(matched)} findings at or above severity '{threshold}'",
                        severity=threshold,
                        score=max_score,
                        context={
                            "threshold": threshold,
                            "count": len(matched),
                            "findings": matched,
                        },
                    )
                )

        elif rule_type == "max_findings_at_or_above":
            threshold = str(rule.get("severity", "high")).lower()
            limit = int(rule.get("count", 0))
            matched = [
                finding
                for finding in findings
                if compare_severity(finding.get("severity", "low"), threshold) >= 0
            ]
            if len(matched) > limit:
                violations.append(
                    _violation(
                        rule="max_findings_at_or_above",
                        message=f"Findings at or above '{threshold}' are {len(matched)}, limit is {limit}",
                        severity=threshold,
                        score=int(max(finding.get("score", 0) for finding in matched)),
                        context={
                            "threshold": threshold,
                            "count": len(matched),
                            "limit": limit,
                            "findings": matched,
                        },
                    )
                )

    return violations
