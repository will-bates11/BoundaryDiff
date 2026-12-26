import warnings
from dataclasses import asdict
from typing import Any, Dict, List

import yaml

from boundarydiff.diff.diff import Diff
from boundarydiff.diff.risk import (
    ISOLATION_LOSS_SCORE,
    PUBLIC_NODES,
    SEVERITY_RANK,
    assess_diff_risk,
    compare_severity,
    isolation_namespace,
    isolation_state,
    matches_marker,
)
from boundarydiff.model.boundary import EdgeType, ExposureState
from boundarydiff.model.generator import mismatches

EDGE_TYPES = {edge_type.value for edge_type in EdgeType}

DEFAULT_INGRESS_EDGE_TYPES = ["calls", "crosses_boundary"]


RULE_FIELDS = {
    "require_complete_coverage": set(),
    "require_same_version": set(),
    "no_new_public_ingress": {"public_markers", "edge_types", "unknown_exposure"},
    "require_network_isolation": {"directions", "namespaces"},
    "max_total_risk_score": {"threshold", "severity"},
    "block_severity_at_or_above": {"severity"},
    "max_findings_at_or_above": {"count", "severity"},
}


class _PolicyLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        self.flatten_mapping(node)
        keys = [self.construct_object(key, deep=deep) for key, _ in node.value]
        if not all(isinstance(key, str) for key in keys) or len(set(keys)) != len(keys):
            raise ValueError("Policy mappings require unique string keys")
        return super().construct_mapping(node, deep)


def _read_rules(policy_path: str) -> List[Dict[str, Any]]:
    try:
        with open(policy_path, "rb") as file:
            raw = file.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError("Policy exceeds 1 MiB")
        policy = yaml.load(raw, Loader=_PolicyLoader)
    except yaml.YAMLError as exc:
        raise ValueError("Invalid YAML policy") from exc
    if not isinstance(policy, dict) or set(policy) != {"rules"}:
        raise ValueError("Policy must be a mapping with a rules list")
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
        if "unknown_exposure" in rule and rule["unknown_exposure"] not in (
            "block",
            "warn",
            "allow",
        ):
            raise ValueError(
                f"Rule {index} unknown_exposure must be block, warn, or allow"
            )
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
    return rules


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


def check_policy(
    diff: Diff,
    policy_path: str,
    risk_report: Dict[str, Any] = None,
    *,
    notices: list[dict[str, Any]] | None = None,
) -> List[Dict[str, Any]]:
    rules = _read_rules(policy_path)

    risk = risk_report or assess_diff_risk(diff)
    risk_summary = risk.get("summary", {})
    findings = risk.get("findings", [])

    risk_by_edge = {}
    for finding in findings:
        if finding.get("kind") != "edge":
            continue
        edge_key = (
            finding.get("from_node"),
            finding.get("to_node"),
            finding.get("edge_type"),
            finding.get("reason"),
        )
        risk_by_edge[edge_key] = finding

    violations: List[Dict[str, Any]] = []
    for rule in rules:
        rule_type = rule.get("type")

        if rule_type == "no_new_public_ingress":
            # Names decide nothing unless the rule asks for it.
            markers = _list_setting(rule.get("public_markers", []))
            ingress_edge_types = set(
                _list_setting(rule.get("edge_types", DEFAULT_INGRESS_EDGE_TYPES))
            )

            for edge in diff.added_edges:
                if edge.type.value not in ingress_edge_types:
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
                            warnings.warn(message, stacklevel=2)
                    if state != ExposureState.PUBLIC:
                        continue
                elif edge.from_node not in PUBLIC_NODES and not matches_marker(
                    edge.from_node, markers
                ):
                    continue
                finding = risk_by_edge.get(
                    (edge.from_node, edge.to_node, edge.type.value, edge.reason), {}
                )
                severity = finding.get("severity", "high")
                score = int(finding.get("score", 7))
                violations.append(
                    _violation(
                        rule="no_new_public_ingress",
                        message=f"New public ingress: {edge.from_node} -> {edge.to_node}",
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
            before = {node.id: node for node in diff.removed_nodes}
            for node in diff.added_nodes:
                namespace = isolation_namespace(node)
                if namespace is None or (
                    namespaces is not None and namespace not in namespaces
                ):
                    continue
                previous = before.get(node.id)
                # A workload that was open before the change is not this
                # change's doing. A new one has to be isolated, and an
                # existing one must not lose isolation.
                missing = [
                    (direction, isolation_state(node, direction))
                    for direction in ISOLATION_LOSS_SCORE
                    if direction in wanted
                    and isolation_state(node, direction) != "isolated"
                    and (
                        previous is None
                        or isolation_state(previous, direction) == "isolated"
                    )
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

        elif rule_type == "max_total_risk_score":
            threshold = int(rule.get("threshold", 0))
            total_score = int(risk_summary.get("total_score", 0))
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
