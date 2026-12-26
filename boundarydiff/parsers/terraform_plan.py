import re
from pathlib import Path

from boundarydiff.diff.diff import edge_key
from boundarydiff.model.artifacts import load_object
from boundarydiff.model.boundary import (
    BoundaryGraph,
    Edge,
    Evidence,
    ExposureState,
    Node,
    NodeType,
)
from boundarydiff.model.coverage import CoverageGap, ScanCoverage
from boundarydiff.parsers.terraform import (
    LOAD_BALANCER_TYPES,
    load_balancer_edge,
    load_balancer_scheme,
    security_group_edges,
)
from boundarydiff.parsers.terraform_datastores import (
    BLOCK_UNRESOLVED_BASIS,
    DATASTORE_TYPES,
    DEFAULT_GROUP,
    DEFAULT_GROUP_MESSAGE,
    GROUP_NAMES_ARGUMENT,
    OUTSIDE_VPC_BASIS,
    PUBLIC_ARGUMENT,
    PUBLIC_BASIS,
    in_default_group,
    is_aurora,
    membership_edge,
    public_access_edge,
)
from boundarydiff.parsers.terraform_types import PLAN_TYPES, access_relevant

RULE_TYPES = {
    "aws_security_group_rule": None,
    "aws_vpc_security_group_ingress_rule": "ingress",
    "aws_vpc_security_group_egress_rule": "egress",
}
RULE_FIELDS = (
    "type",
    "security_group_id",
    "security_groups",
    "source_security_group_id",
    "referenced_security_group_id",
    "cidr_blocks",
    "ipv6_cidr_blocks",
    "cidr_ipv4",
    "cidr_ipv6",
    "protocol",
    "ip_protocol",
    "from_port",
    "to_port",
    "self",
    "prefix_list_ids",
    "prefix_list_id",
)


def _records(value: object, name: str) -> list[dict]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError(f"Terraform plan {name} must be an array of objects")
    return value


def _resources(root: dict) -> list[dict]:
    result = []
    modules = [root]
    while modules:
        module = modules.pop()
        result.extend(_records(module.get("resources", []), "module resources"))
        modules.extend(
            reversed(_records(module.get("child_modules", []), "child_modules"))
        )
    return result


def _marked(mask: object) -> bool:
    if isinstance(mask, dict):
        return any(_marked(item) for item in mask.values())
    if isinstance(mask, list):
        return any(_marked(item) for item in mask)
    return mask is not False and mask is not None


def _field_marked(mask: object, field: str) -> bool:
    return _marked(mask.get(field)) if isinstance(mask, dict) else _marked(mask)


def _string_list(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _valid_rule_field(field: str, value: object) -> bool:
    if field in ("from_port", "to_port"):
        return type(value) is int
    if field == "self":
        return isinstance(value, bool)
    if field in ("protocol", "ip_protocol"):
        return isinstance(value, str) and (
            value in {"tcp", "udp", "icmp", "icmpv6", "all", "-1"}
            or (re.fullmatch(r"[0-9]{1,3}", value) is not None and int(value) <= 255)
        )
    if field in (
        "security_groups",
        "cidr_blocks",
        "ipv6_cidr_blocks",
        "prefix_list_ids",
    ):
        return _string_list(value)
    return isinstance(value, str)


def parse_terraform_plan(path: Path) -> BoundaryGraph:
    """Read the selected AWS network fields of a Terraform show -json plan."""
    if path.is_symlink() or not path.is_file():
        raise ValueError("Terraform plan must be a regular JSON file")
    data = load_object(path)
    version = data.get("format_version")
    if not isinstance(version, str) or not re.fullmatch(r"1\.\d+", version):
        raise ValueError("Terraform plan requires JSON format_version 1.x")
    if data.get("errored"):
        raise ValueError("Terraform reported an errored plan")
    planned = data.get("planned_values")
    root = planned.get("root_module") if isinstance(planned, dict) else None
    if not isinstance(root, dict) or "resource_changes" not in data:
        raise ValueError(
            "Expected a Terraform plan with planned_values and resource_changes"
        )

    changes = {}
    for change in _records(data["resource_changes"], "resource_changes"):
        address = change.get("address")
        # Move/import plans can repeat an address for a deposed object. Only the
        # current object's masks apply to the planned values.
        if change.get("deposed") is not None:
            continue
        if not isinstance(address, str) or not isinstance(change.get("change"), dict):
            raise ValueError("Invalid Terraform resource change record")
        if address in changes:
            raise ValueError("Duplicate Terraform resource change address")
        changes[address] = change["change"]

    nodes: dict[str, Node] = {}
    gaps: list[CoverageGap] = []
    addresses: set[str] = set()
    ids: dict[str, set[str]] = {}
    rules: list[dict] = []
    lb_edges: list[Edge] = []
    # (node ID, address, evidence, provider IDs of its security groups)
    memberships: list[tuple[str, str, list[Evidence], list[str]]] = []
    unmodeled = 0
    if data.get("complete") is False or data.get("deferred_changes"):
        gaps.append(
            CoverageGap(
                "terraform.plan_incomplete",
                path.name,
                "plan",
                "Terraform reports that the plan is incomplete or contains deferred changes",
            )
        )

    def record_gap(address: str, code: str, message: str) -> None:
        gaps.append(CoverageGap(code, path.name, address, message))

    for resource in _resources(root):
        if resource.get("mode") == "data":
            continue
        address = resource.get("address")
        resource_type = resource.get("type")
        name = resource.get("name")
        if not all(
            isinstance(item, str) and item for item in (address, resource_type, name)
        ):
            raise ValueError("Terraform plan resource requires address, type, and name")
        if any(ord(char) < 32 for char in address):
            raise ValueError("Terraform plan address contains control characters")
        if address in addresses:
            raise ValueError("Duplicate Terraform planned resource address")
        addresses.add(address)
        if resource_type not in PLAN_TYPES:
            unmodeled += 1
            if resource_type.startswith(("aws_iam_", "aws_vpc_security_group_")) or (
                resource_type
                in {"aws_instance", "aws_lambda_function", "aws_ecs_task_definition"}
            ):
                record_gap(
                    address,
                    "terraform.plan_resource_unmodeled",
                    "This resource type is outside the resolved network analysis scope",
                )
            elif access_relevant(resource_type):
                record_gap(
                    address,
                    "terraform.resource_type_unmodeled",
                    "This resource type can grant access or expose an endpoint and is not evaluated",
                )
            continue

        values = resource.get("values")
        if not isinstance(values, dict):
            record_gap(
                address,
                "terraform.plan_values_unavailable",
                "Planned resource values are unavailable",
            )
            continue
        change = changes.get(address, {})
        masks = (
            change.get("after_unknown", {}),
            change.get("after_sensitive", {}),
            resource.get("sensitive_values", {}),
        )

        def available(field: str, *, diagnostic: bool = True):
            if any(_field_marked(mask, field) for mask in masks):
                if diagnostic:
                    record_gap(
                        address,
                        "terraform.plan_value_unavailable",
                        f"Planned field {field} is unknown or sensitive",
                    )
                return None
            return values.get(field)

        def rule_values(raw: dict) -> dict:
            result = {}
            for field in RULE_FIELDS:
                value = raw.get(field)
                if value is None:
                    continue
                if not _valid_rule_field(field, value):
                    record_gap(
                        address,
                        "terraform.plan_value_unmodeled",
                        f"Planned rule field {field} has an unsupported value type",
                    )
                    continue
                result[field] = value
            for short, long in (
                ("cidr_ipv4", "cidr_blocks"),
                ("cidr_ipv6", "ipv6_cidr_blocks"),
            ):
                if short in result:
                    result[long] = [*result.get(long, []), result[short]]
            if "ip_protocol" in result:
                result["protocol"] = result["ip_protocol"]
            if (
                result.get("self")
                or result.get("prefix_list_ids")
                or result.get("prefix_list_id")
            ):
                record_gap(
                    address,
                    "terraform.plan_peer_unmodeled",
                    "Security-group self references and prefix-list peers are not modeled",
                )
            if "security_groups" in result:
                result["peer_security_groups"] = result["security_groups"]
            result.update(file=path.name, resource_name=address)
            return result

        label = name if address == f"{resource_type}.{name}" else address
        evidence = [Evidence(file=path.name, resource_name=address)]
        if resource_type == "aws_security_group":
            node_id = f"boundary:{label}"
            nodes[node_id] = Node(node_id, NodeType.BOUNDARY, label, {}, evidence)
            provider_id = available("id", diagnostic=False)
            if isinstance(provider_id, str) and provider_id:
                ids.setdefault(provider_id, set()).add(node_id)
            for direction in ("ingress", "egress"):
                inline = available(direction)
                if inline is None:
                    continue
                for raw in _records(inline, f"security-group {direction}"):
                    rules.append(
                        rule_values(raw)
                        | {"type": direction, "security_group_node_id": node_id}
                    )
        elif resource_type in LOAD_BALANCER_TYPES:
            internal = available("internal")
            scheme = load_balancer_scheme(
                internal, available("load_balancer_type", diagnostic=False)
            )
            if scheme == "unknown":
                if internal is not None:
                    record_gap(
                        address,
                        "terraform.plan_value_unmodeled",
                        "Load-balancer internal field is not boolean",
                    )
                elif not any(_field_marked(mask, "internal") for mask in masks):
                    # A masked field was already reported by available().
                    record_gap(
                        address,
                        "terraform.plan_value_unavailable",
                        "Planned field internal is absent",
                    )
            node_id = f"endpoint:{resource_type}:{label}"
            nodes[node_id] = Node(
                node_id, NodeType.ENDPOINT, label, {"declared_scheme": scheme}, evidence
            )
            lb_edges.append(load_balancer_edge(node_id, scheme, evidence, nodes))
        elif resource_type in DATASTORE_TYPES:
            kind = DATASTORE_TYPES[resource_type]
            node_id = f"datastore:{resource_type}:{label}"
            nodes[node_id] = Node(node_id, NodeType.DATASTORE, label, {}, evidence)
            # What holds the groups argument: its values, their masks, and
            # the name of the field in a message.
            holders = [(values, masks, kind.groups)]
            if kind.block:
                marks = [
                    mask.get(kind.block) if isinstance(mask, dict) else mask
                    for mask in masks
                ]
                blocks = values.get(kind.block)
                problem = None
                if any(
                    _marked(mark) and not isinstance(mark, (dict, list))
                    for mark in marks
                ):
                    problem = (
                        "terraform.plan_value_unavailable",
                        f"Planned field {kind.block} is unknown or sensitive",
                    )
                elif blocks is None:
                    problem = (
                        "terraform.plan_value_unavailable",
                        f"Planned field {kind.block} is absent",
                    )
                elif not isinstance(blocks, list) or not all(
                    isinstance(block, dict) for block in blocks
                ):
                    problem = (
                        "terraform.plan_value_unmodeled",
                        f"Planned field {kind.block} is not a list of blocks",
                    )
                if problem:
                    record_gap(address, *problem)
                if problem or not blocks:
                    lb_edges.append(
                        public_access_edge(
                            node_id,
                            ExposureState.UNKNOWN if problem else ExposureState.PUBLIC,
                            OUTSIDE_VPC_BASIS,
                            evidence,
                            nodes,
                            BLOCK_UNRESOLVED_BASIS,
                        )
                    )
                    continue
                holders = [
                    (
                        block,
                        [
                            mark[index]
                            for mark in marks
                            if isinstance(mark, list) and index < len(mark)
                        ],
                        f"{kind.block}.{kind.groups}",
                    )
                    for index, block in enumerate(blocks)
                ]
            group_ids: list = []
            known = True
            for holder, holder_masks, field in holders:
                if any(_field_marked(mask, kind.groups) for mask in holder_masks):
                    record_gap(
                        address,
                        "terraform.plan_value_unavailable",
                        f"Planned field {field} is unknown or sensitive",
                    )
                    known = False
                elif (listed := holder.get(kind.groups)) is None:
                    continue
                elif not _string_list(listed):
                    record_gap(
                        address,
                        "terraform.plan_value_unmodeled",
                        f"Planned field {field} is not a list of IDs",
                    )
                    known = False
                else:
                    group_ids.extend(listed)
            if kind.group_names and values.get(GROUP_NAMES_ARGUMENT):
                # A name matches no group of the plan, which has only IDs.
                group_ids.append("")
            if group_ids:
                memberships.append((node_id, address, evidence, group_ids))
            elif known and in_default_group(kind, values):
                record_gap(address, DEFAULT_GROUP, DEFAULT_GROUP_MESSAGE)
            if not kind.public:
                continue
            # An Aurora cluster has no public access of its own, and a plan
            # leaves the field unknown or unset for one.
            aurora = is_aurora(available("engine", diagnostic=False))
            public = available(PUBLIC_ARGUMENT, diagnostic=not aurora)
            if public is False or (aurora and public is None):
                continue
            if public is not True and public is not None:
                record_gap(
                    address,
                    "terraform.plan_value_unmodeled",
                    "Datastore publicly_accessible field is not boolean",
                )
            elif public is None and not any(
                _field_marked(mask, PUBLIC_ARGUMENT) for mask in masks
            ):
                # A masked field was already reported by available().
                record_gap(
                    address,
                    "terraform.plan_value_unavailable",
                    "Planned field publicly_accessible is absent",
                )
            state = ExposureState.PUBLIC if public is True else ExposureState.UNKNOWN
            lb_edges.append(
                public_access_edge(node_id, state, PUBLIC_BASIS, evidence, nodes)
            )
        else:
            rule = rule_values({key: available(key) for key in RULE_FIELDS})
            if (direction := RULE_TYPES[resource_type]) is not None:
                rule["type"] = direction
            rules.append(rule)

    def resolve_group(provider_id: object) -> str:
        matches = ids.get(provider_id, set()) if isinstance(provider_id, str) else set()
        return next(iter(matches)) if len(matches) == 1 else ""

    edges = lb_edges + security_group_edges(rules, nodes, resolve_group, gaps)
    for node_id, address, evidence, group_ids in memberships:
        groups = [resolve_group(group_id) for group_id in dict.fromkeys(group_ids)]
        edges.extend(
            membership_edge(group, node_id, evidence) for group in filter(None, groups)
        )
        if not all(groups):
            record_gap(
                address,
                "terraform.datastore_security_group_unresolved",
                "A security group of this datastore is not in the plan, so rules "
                "into it are not related to the datastore",
            )
    coverage = ScanCoverage.collect((path.name,), gaps, ("terraform-plan",), unmodeled)
    return BoundaryGraph(
        list(nodes.values()),
        list({edge_key(edge): edge for edge in edges}.values()),
        coverage=coverage,
    )
