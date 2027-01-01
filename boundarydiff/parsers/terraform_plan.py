import re
from collections.abc import Callable, Sequence
from dataclasses import replace
from functools import cache, partial
from pathlib import Path

from boundarydiff.diff.diff import edge_key
from boundarydiff.model.artifacts import load_object
from boundarydiff.model.boundary import (
    BoundaryGraph,
    Edge,
    EdgeType,
    Evidence,
    ExposureState,
    Node,
    NodeType,
)
from boundarydiff.model.coverage import CoverageGap, ScanCoverage
from boundarydiff.parsers.cloud_identity import (
    ADDON,
    ADDON_BLOCK,
    ADDON_PREFIX,
    ADDON_REASON,
    ADDON_ROLE,
    ASSOCIATION,
    ASSOCIATION_REASON,
    ASSOCIATION_UNRESOLVED,
    associated_account,
)
from boundarydiff.parsers.collection_access import (
    COLLECTION,
    COLLECTION_TYPES,
    ENCRYPTION,
    SECURITY_POLICY,
    VPC_ENDPOINT,
    Collection,
    Policies,
    Policy,
)
from boundarydiff.parsers.datastore_fronts import (
    BEHIND_OF,
    NAME_ARGUMENTS,
    PROXY,
    PROXY_TARGET,
    Front,
    Named,
    front_edges,
    named_arguments,
)
from boundarydiff.parsers.detached_rules import DetachedRules
from boundarydiff.parsers.domain_access import (
    ANONYMOUS,
    HASH,
    LOGIN,
    LOGIN_BLOCK,
    LOGIN_NOT_KNOWN,
    NAME_ARGUMENT,
    POLICY_ARGUMENT,
    POLICY_TYPES,
    UNDECIDED,
    UNMATCHED,
    admitted,
    decide,
    demands_login,
    planned_document,
    policies_hash,
)
from boundarydiff.parsers.google_projects import project_roles, without_settled
from boundarydiff.parsers.group_members import (
    ADDRESS_ARGUMENT,
    GROUPS_OF,
    UNRESOLVED_MESSAGE,
    Member,
    address_metadata,
    has_address,
    member_edges,
)
from boundarydiff.parsers.group_members import UNRESOLVED as MEMBER_UNRESOLVED
from boundarydiff.parsers.iam_databases import (
    DATABASE_TYPES,
    Database,
    Databases,
    database,
    policy_grants,
)
from boundarydiff.parsers.iam_datastores import (
    BUCKET,
    GRANTED_TYPES,
    PLANNED_REFERENCE,
    UNRESOLVED,
    Declarations,
    Declared,
    gap_messages,
    grant_edges,
)
from boundarydiff.parsers.iam_policy import (
    TRUST_REASON,
    PolicySources,
    assuming_principals,
    literal_policy_name,
    managed_policy_statements,
    named_policy_metadata,
    own_policy_name,
    policy_metadata,
    unread_policies_hash,
)
from boundarydiff.parsers.identity_bindings import (
    AZURE_IDENTITY,
    CREDENTIAL,
    GOOGLE_ACCOUNT,
    TARGETS,
    PlannedResource,
    account_bindings,
    credential_bindings,
    declared_in_plan,
)
from boundarydiff.parsers.moved_resources import moved_in_plan
from boundarydiff.parsers.open_endpoints import (
    BASES,
    CLUSTER_BLOCK,
    CLUSTER_RANGES,
    DEFAULT_GROUP_PREFIX,
    is_open,
    open_edge,
)
from boundarydiff.parsers.open_endpoints import DEFAULT_GROUP as DEFAULT_GROUP_TYPE
from boundarydiff.parsers.plan_documents import (
    Known,
    PlanDocuments,
    marked,
    planned_content,
)
from boundarydiff.parsers.plan_references import (
    GROUP,
    POLICY,
    PROFILE,
    ROLE,
    Module,
    Planned,
    PlanReferences,
    Target,
)
from boundarydiff.parsers.resource_policy import (
    ACCESS_TYPES,
    ACCOUNT_BLOCK,
    ACL,
    BLOCK,
    BLOCK_ARGUMENTS,
    BUCKET_GRANTEES,
    CANNED,
    GRANTEES,
    MAY_NOT_APPLY,
    OF_BUCKET,
    POLICY_OF,
    UNKNOWN_TARGET,
    PolicyOf,
    ResourceAccess,
    named_datastore,
    outside_principal,
    public_acl,
)
from boundarydiff.parsers.resource_policy import UNRESOLVED as POLICY_UNRESOLVED
from boundarydiff.parsers.terraform import (
    LOAD_BALANCER_TYPES,
    POLICY_ARN_PATTERN,
    ROLE_ARN_PATTERN,
    literal_name,
    load_balancer_edge,
    load_balancer_scheme,
    security_group_edges,
)
from boundarydiff.parsers.terraform_configuration import PlanConfiguration
from boundarydiff.parsers.terraform_datastores import (
    BLOCK_UNRESOLVED_BASIS,
    DATASTORE_TYPES,
    DEFAULT_GROUP,
    DEFAULT_GROUP_MESSAGE,
    GROUP_NAMES_ARGUMENT,
    OUTSIDE_VPC_BASIS,
    PUBLIC_ARGUMENT,
    PUBLIC_BASIS,
    PublicSetting,
    in_default_group,
    is_aurora,
    membership_edge,
    public_access_edge,
)
from boundarydiff.parsers.terraform_types import (
    PARTIAL_TYPES,
    PLAN_TYPES,
    POLICY_ARGUMENTS,
    unevaluated,
    writes_policy,
)

MEMBER_PREFIXES = {
    "aws_instance": "workload:ec2:",
    "aws_lambda_function": "workload:lambda:",
}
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


# The argument of an inline rule that lists its peer groups.
PEERS = "security_groups"
# The arguments of a rule that hold the ID of one group.
GROUP_ID_FIELDS = frozenset(
    {
        "security_group_id",
        "source_security_group_id",
        "referenced_security_group_id",
    }
)


def _records(value: object, name: str) -> list[dict]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError(f"Terraform plan {name} must be an array of objects")
    return value


def _resources(root: dict, configuration: object = None) -> list[tuple[dict, Module]]:
    """Each planned resource, with its module."""
    written = (
        configuration.get("root_module") if isinstance(configuration, dict) else None
    )
    result = []
    modules = [(root, Module("", written if isinstance(written, dict) else None))]
    while modules:
        planned, module = modules.pop()
        result.extend(
            (resource, module)
            for resource in _records(planned.get("resources", []), "module resources")
        )
        modules.extend(
            (child, module.child(child.get("address")))
            for child in reversed(
                _records(planned.get("child_modules", []), "child_modules")
            )
        )
    return result


def _known_value(resource: dict, change: dict, argument: str) -> object:
    """An argument of a planned resource, or None if it is withheld."""
    values = resource.get("values")
    masks = (
        change.get("after_unknown"),
        change.get("after_sensitive"),
        resource.get("sensitive_values"),
    )
    if not isinstance(values, dict) or any(
        marked(mask.get(argument) if isinstance(mask, dict) else mask) for mask in masks
    ):
        return None
    return values.get(argument)


def _referred(
    references: PlanReferences,
    address: str,
    expressions: dict | None,
    argument: str,
    resource_type: str,
) -> str:
    """The address of the resource that an unknown argument refers to, or ""."""
    target = Target((resource_type,), frozenset({"email", "id", "name"}))
    found = references.follow(
        address, (expressions or {}).get(argument), target, (argument,)
    )
    return found.address if found else ""


def _known_values(
    resources: list[tuple[dict, Module]], changes: dict, prior_state: object
) -> dict[str, Known]:
    """The values of the planned resources and of the data sources that the
    plan has read, by address, with what is unknown and what is sensitive."""
    known: dict[str, Known] = {}
    values = prior_state.get("values") if isinstance(prior_state, dict) else None
    root = values.get("root_module") if isinstance(values, dict) else None
    read = _resources(root) if isinstance(root, dict) else []
    for items, mode in ((read, "data"), (resources, "managed")):
        for item, _ in items:
            address = item.get("address")
            if not isinstance(address, str) or item.get("mode") != mode:
                continue
            if mode == "data" and address in changes:
                # It is read again during apply, and the state is older.
                continue
            held = item.get("values")
            change = changes.get(address, {}) if mode == "managed" else {}
            known[address] = (
                held if isinstance(held, dict) else {},
                change.get("after_unknown", {}),
                (item.get("sensitive_values", {}), change.get("after_sensitive", {})),
            )
    return known


def _configured(written: object, resource_type: str, name: str) -> dict:
    """What the configuration section holds for a resource, or nothing."""
    resources = written.get("resources") if isinstance(written, dict) else None
    for item in resources if isinstance(resources, list) else []:
        if isinstance(item, dict) and item.get("address") == f"{resource_type}.{name}":
            return item
    return {}


def _expressions(configured: dict) -> dict | None:
    """The arguments that the configuration writes for a resource.

    None where the plan does not say: it has no configuration, or not the
    module or the resource, or holds something else in its place.
    """
    expressions = configured.get("expressions", {}) if configured else None
    return expressions if isinstance(expressions, dict) else None


def _as_expressions(written: object) -> dict | None:
    return written if isinstance(written, dict) else None


def _unwritten(expressions: dict | None, field: str) -> bool:
    """Whether the configuration leaves an argument to the provider.

    The provider fills in an argument that is optional and computed when the
    configuration does not write it or writes it empty. In the plan of a new
    resource such an argument is unknown, and that says nothing about what
    the configuration grants. Where the plan does not hold the configuration
    of the resource, the argument counts as written.
    """
    if expressions is None:
        return False
    if field not in expressions:
        return True
    expression = expressions[field]
    return (
        isinstance(expression, dict)
        and "constant_value" in expression
        and not expression["constant_value"]
    )


def _mark(mask: object, field: str) -> object:
    return mask.get(field) if isinstance(mask, dict) else mask


def _entry(mark: object, index: int) -> object:
    """The mark of one block of a list of blocks."""
    return mark[index] if isinstance(mark, list) and index < len(mark) else None


def _written_block(
    expressions: dict, name: str, key: str, planned: dict, count: int
) -> dict:
    """What the configuration writes for one planned block of a set, or {}.

    A plan has the blocks of a set in an order of its own. key is the argument
    that tells them apart, and count is how many the plan has.
    """
    written = expressions.get(name)
    if not isinstance(written, list):
        return {}
    blocks = [block for block in written if isinstance(block, dict)]
    if len(blocks) == count == 1:
        return blocks[0]
    found = [
        block
        for block in blocks
        if isinstance(block.get(key), dict)
        and isinstance(planned.get(key), str)
        and block[key].get("constant_value") == planned[key]
    ]
    return found[0] if len(found) == 1 else {}


def _field_marked(mask: object, field: str) -> bool:
    return marked(_mark(mask, field))


# Stands for a planned value that is unknown or sensitive.
WITHHELD = object()


def _planned_at(values: dict, masks: Sequence[object], path: tuple[str, ...]) -> list:
    """Every value planned at a path of nested blocks.

    WITHHELD stands for one that is unknown or sensitive, and None for one
    that has another shape. An argument that is not set gives no value.
    """
    name, *inner = path
    marks = [_mark(mask, name) for mask in masks]
    if any(marked(mark) and not (inner and isinstance(mark, list)) for mark in marks):
        return [WITHHELD]
    value = values.get(name)
    if not inner:
        return [] if value is None else [value]
    if value is None:
        value = []
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        return [None]
    # The values leave out a block that is unknown, and its mark stays.
    left_out = any(
        isinstance(mark, list) and marked(mark[len(value) :]) for mark in marks
    )
    return [WITHHELD] * left_out + [
        found
        for index, block in enumerate(value)
        for found in _planned_at(
            block,
            [
                mark[index]
                for mark in marks
                if isinstance(mark, list) and index < len(mark)
            ],
            tuple(inner),
        )
    ]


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


IAM_TYPES = frozenset(
    {
        "aws_ecs_task_definition",
        "aws_eks_addon",
        "aws_eks_pod_identity_association",
        "aws_iam_instance_profile",
        "aws_iam_policy",
        "aws_iam_role",
        "aws_iam_role_policy",
        "aws_iam_role_policy_attachment",
        "aws_instance",
        "aws_lambda_function",
    }
)
UNAVAILABLE = "terraform.plan_value_unavailable"
READ_IN_PART = (
    "Planned field {} is unknown until apply, and the configuration directory "
    "does not show all of it"
)
# In place of a value that the plan leaves unknown or marks sensitive. The
# coverage gap is recorded where the field is read.
WITHHELD = object()
# The account of an ARN of a policy that AWS manages.
AWS_MANAGED_POLICY = ":iam::aws:policy/"
NAMED = {
    "role": ("roles", "identity:iam_role:", NodeType.IDENTITY, ROLE_ARN_PATTERN),
    "policy": (
        "policies",
        "boundary:iam_policy:",
        NodeType.BOUNDARY,
        POLICY_ARN_PATTERN,
    ),
}


def _open_list(field: str, found: Planned) -> str:
    """The gap of a list that is unknown and refers to one resource.

    The plan lists the reference and no literal beside it, so the resource is
    in the list and may not be alone there.
    """
    return (
        f"Planned field {field} is unknown, and nothing shows that it lists "
        f"only {found.address}"
    )


def _others(listed: object, mark: object) -> list[str] | None:
    """The known entries of a list with one entry that is unknown.

    Some providers plan the entries of a list apart, so that the plan shows
    how many it has. None for any other list.
    """
    if (
        not isinstance(listed, list)
        or not isinstance(mark, list)
        or len(listed) != len(mark)
        or [item for item in mark if item is not False] != [True]
    ):
        return None
    known = [item for item, unknown in zip(listed, mark) if not unknown]
    return known if _string_list(known) else None


def access_targets(
    kind: PolicyOf, value: object, granted: list[Declared]
) -> list[tuple[str, str, str]]:
    """The datastores of a plan that an argument names: the type, the node ID,
    and the name of each. One outside the plan is known by its name.
    """
    if isinstance(value, Planned):
        return [
            (item.resource_type, item.node_id, item.label)
            for item in granted
            if item.label == value.address
        ]
    if not isinstance(value, str):
        return []
    resource_type, name = named_datastore(kind, value)
    if not name:
        return []
    found = [
        item.node_id
        for item in granted
        if (item.resource_type, item.name) == (resource_type, name)
    ]
    outside = f"datastore:{resource_type}:{name}"
    if not found and any(item.node_id == outside for item in granted):
        # The ID is that of a planned one with another name.
        return []
    return [(resource_type, node_id, name) for node_id in found or [outside]]


# An argument that takes a list, of which lists_one says what else is in it.
LISTS = frozenset({"managed_policy_arns"})
# The inline policies of a role are what the provider fills in, or are unless
# a dynamic block writes them.
UNCERTAIN = "inline_policy, perhaps"
INLINE_FILLED = frozenset({"inline_policy", UNCERTAIN})
UNCONFIRMED = "terraform.plan_removal_unconfirmed"
PERHAPS_DYNAMIC = (
    "Whether a dynamic block of the {} writes the same now is not known "
    "without the configuration directory"
)


def _planned_role(value: object) -> Planned | None:
    """The role of the plan that a principal refers to by its address."""
    named = PLANNED_REFERENCE.fullmatch(value) if isinstance(value, str) else None
    if named is None or named.group(2) != "aws_iam_role":
        return None
    return Planned(named.group(1))


class _PlannedIam:
    """The IAM resources of a plan and the relationships between them.

    A plan gives a role, a policy or an instance profile by the name or the
    ARN that Terraform resolved, and not by a reference. So every resource
    is read first, and the relationships are made once the names of the
    whole plan are known. A value that is unknown until apply relates
    nothing, and no node stands in for it.
    """

    def __init__(self, nodes: dict[str, Node], record_gap) -> None:
        self.nodes = nodes
        self.record_gap = record_gap
        # The nodes of planned resources, which a name alone must not reach.
        self.declared: set[str] = set()
        # Address of each planned role and policy -> its node ID.
        self.resources: dict[str, str] = {}
        # Per kind, (node ID, name, ARN) of each planned role or policy.
        self.named: dict[str, list[tuple[str, object, object]]] = {
            "role": [],
            "policy": [],
        }
        # (address, name, role) of each planned instance profile.
        self.profiles: list[tuple[str, object, object]] = []
        # (node ID, address, evidence, reason, value, whether it is a profile)
        self.workloads: list[tuple] = []
        # (address, evidence, role, policy ARN)
        self.attachments: list[tuple] = []
        # (address, evidence, node ID, name, planned name, metadata, role)
        self.inline: list[tuple] = []
        # (node ID, label, address, evidence, policy ARNs, inline blocks, name,
        # the arguments of these that the provider fills in)
        self.roles: list[tuple] = []
        # (role node, address, value) of each permissions boundary
        self.boundaries: list[tuple[str, str, object]] = []
        # What the plan destroys: the name of each role, and (role, policy) of
        # each attachment, by its ARN, and of each inline policy, by its name.
        self.destroyed: dict[str, set[tuple]] = {}
        # (role, policy) of each inline policy among them -> its document.
        self.destroyed_documents: dict[tuple, object] = {}
        # Node ID of each policy whose document can name a bucket or a
        # table -> the evidence of the resource that declares it.
        self.documents: dict[str, list[Evidence]] = {}
        # Node ID of each AWS managed policy that is attached and known ->
        # what it allows, and the evidence of what attaches it first.
        self.managed: dict[str, tuple[list, list[Evidence]]] = {}
        self.edges: dict[tuple, Edge] = {}

    def destroy(self, resource_type: object, before: object) -> None:
        """Record a resource that the plan destroys, by the values it had."""
        fields = {
            "aws_iam_role": ("name",),
            "aws_iam_role_policy_attachment": ("role", "policy_arn"),
            "aws_iam_role_policy": ("role", "name"),
        }.get(resource_type if isinstance(resource_type, str) else "")
        if fields is None or not isinstance(before, dict):
            return
        values = tuple(before.get(field) for field in fields)
        if all(isinstance(value, str) for value in values):
            self.destroyed.setdefault(str(resource_type), set()).add(values)
            if resource_type == "aws_iam_role_policy":
                self.destroyed_documents[values] = before.get("policy")

    def detached(self, resource_type: str, role: object, policy: object) -> bool:
        """Whether the plan takes a policy off a role that lists it.

        A role is known by its name alone, which is unique in an account and
        not in a plan. A policy stays on a role whose name another role of
        the plan has, or had, because either could be the one that loses it.
        """
        if not isinstance(role, str):
            return False
        named = [name for _, name, _ in self.named["role"] if name == role]
        return (
            (role, policy) in self.destroyed.get(resource_type, ())
            and len(named) == 1
            and (role,) not in self.destroyed.get("aws_iam_role", ())
        )

    def left_blocks(
        self, address: str, role: object, blocks: list, filled: set[str]
    ) -> list:
        """The inline policies that a role still has.

        A dynamic block of the role can have taken over a policy whose own
        resource the plan destroys, and only the files say so. Where they are
        not known, a policy with the same document is left out all the same:
        the role had it before, so nothing that is granted anew goes unseen.
        """
        left = []
        for policy, metadata in blocks:
            if filled.isdisjoint(INLINE_FILLED) or not self.detached(
                "aws_iam_role_policy", role, policy
            ):
                left.append((policy, metadata))
            elif UNCERTAIN in filled:
                before = self.destroyed_documents[role, policy]
                if (
                    not before
                    or metadata != policy_metadata(before, PolicySources())[0]
                ):
                    left.append((policy, metadata))
                    continue
                self.record_gap(
                    address,
                    UNCONFIRMED,
                    f"Inline policy {policy} is left out, because the plan "
                    "destroys its resource. " + PERHAPS_DYNAMIC.format("role"),
                )
        return left

    def read(
        self,
        resource_type: str,
        label: str,
        address: str,
        evidence: list[Evidence],
        values: dict,
        masks: tuple,
        expressions: dict | None,
        generates: Callable[[str], bool | None],
        unlisted: Callable[[str], str],
        reference: Callable[..., Planned | None],
        lists_one: Callable[..., bool],
        from_files: Callable[..., str | None],
        from_blocks: Callable[[str], dict[str, str]],
    ) -> None:
        """Record one planned resource and the fields that relate it.

        generates says whether a dynamic block writes the blocks of a type, or
        None where that is not known. unlisted says what is wrong with an
        unknown block that the configuration section does not list, or ""
        where nothing writes it. reference gives the planned resource that an
        unknown argument stands for, and lists_one says whether the files show
        that such a list has no other entry. from_files gives a document that
        is unknown until apply, and from_blocks those of the blocks of a type
        by their names.
        """

        def field(name: str, report: bool = True, target: Target | None = None):
            if any(_field_marked(mask, name) for mask in masks):
                if target and (found := reference(target, name)):
                    return found
                if report:
                    self.record_gap(
                        address,
                        UNAVAILABLE,
                        f"Planned field {name} is unknown or sensitive",
                    )
                return WITHHELD
            return values.get(name)

        def document(name: str, in_part: bool = True):
            found = from_files(name, in_part)
            return field(name) if found is None else found

        def computed(name: str) -> bool:
            """Whether a field is unknown only because the provider fills it."""
            unknown, *sensitive = masks
            return (
                _mark(unknown, name) is True
                and not any(_field_marked(mask, name) for mask in sensitive)
                and _unwritten(expressions, name)
            )

        def declare(
            prefix: str, node_type: NodeType, metadata: dict | None = None, name=label
        ):
            node_id = f"{prefix}{name}"
            self.nodes[node_id] = Node(
                node_id, node_type, label, metadata or {}, evidence
            )
            self.declared.add(node_id)
            return node_id

        def workload(node_id: str, reason: str, value: object, profile=False):
            self.workloads.append((node_id, address, evidence, reason, value, profile))

        if resource_type == "aws_iam_role":
            # Whom a role trusts can take a relationship away, so a document
            # that is known in part says too little.
            metadata = self.document(address, document("assume_role_policy", False))
            boundary = field("permissions_boundary", target=POLICY)
            if boundary is not WITHHELD and boundary is not None:
                if not isinstance(boundary, Planned):
                    metadata["permissions_boundary"] = boundary
                self.boundaries.append(
                    (f"identity:iam_role:{label}", address, boundary)
                )
            name = field("name", report=False)
            if isinstance(name, str) and name:
                # What a Kubernetes service account knows the role by.
                metadata["role_name"] = name
            node_id = declare("identity:iam_role:", NodeType.IDENTITY, metadata)
            self.resources[address] = node_id
            self.named["role"].append((node_id, name, field("arn", report=False)))
            managed = None
            if not computed("managed_policy_arns"):
                managed = field("managed_policy_arns", target=POLICY)
            if isinstance(managed, Planned):
                if not lists_one("managed_policy_arns"):
                    self.record_gap(
                        address,
                        UNAVAILABLE,
                        _open_list("managed_policy_arns", managed),
                    )
                managed = [managed]
            problem = "Planned field inline_policy is unknown or sensitive"
            if computed("inline_policy"):
                problem = unlisted("inline_policy")
            blocks = self.blocks(address, values, masks, problem, from_blocks)
            filled = set()
            if _unwritten(expressions, "managed_policy_arns"):
                filled.add("managed_policy_arns")
            # The configuration section lists every argument, and not every
            # block, so that a block is absent there says too little.
            if _unwritten(expressions, "inline_policy"):
                generated = generates("inline_policy")
                if generated is not True:
                    filled.add("inline_policy" if generated is False else UNCERTAIN)
            self.roles.append(
                (node_id, label, address, evidence, managed, blocks, name, filled)
            )
        elif resource_type == "aws_iam_policy":
            node_id = declare(
                "boundary:iam_policy:",
                NodeType.BOUNDARY,
                self.document(address, document("policy")),
                own_policy_name(label),
            )
            self.documents[node_id] = evidence
            self.resources[address] = node_id
            self.named["policy"].append(
                (node_id, field("name", report=False), field("arn", report=False))
            )
        elif resource_type == "aws_iam_instance_profile":
            declare("identity:iam_profile:", NodeType.IDENTITY)
            self.profiles.append(
                (address, field("name", report=False), field("role", target=ROLE))
            )
        elif resource_type == "aws_instance":
            profile = None
            if not computed("iam_instance_profile"):
                profile = field("iam_instance_profile", target=PROFILE)
            workload(
                declare("workload:ec2:", NodeType.WORKLOAD),
                "EC2 instance uses IAM instance profile",
                profile,
                True,
            )
        elif resource_type == "aws_lambda_function":
            workload(
                declare("workload:lambda:", NodeType.WORKLOAD),
                "Lambda function assumes IAM role",
                field("role", target=ROLE),
            )
        elif resource_type == "aws_ecs_task_definition":
            node_id = declare("workload:ecs_task:", NodeType.WORKLOAD)
            workload(
                node_id,
                "ECS task assumes IAM task role",
                field("task_role_arn", target=ROLE),
            )
            workload(
                node_id,
                "ECS task assumes IAM execution role",
                field("execution_role_arn", target=ROLE),
            )
        elif resource_type == ADDON:
            given = [(ADDON_REASON, field(ADDON_ROLE, target=ROLE))] + [
                (ASSOCIATION_REASON, role)
                for role in self.block_roles(address, values, masks, reference)
            ]
            if any(role for _, role in given):
                node_id = declare(ADDON_PREFIX, NodeType.WORKLOAD)
                for reason, role in given:
                    workload(node_id, reason, role)
        elif resource_type == ASSOCIATION:
            namespace, name = field("namespace"), field("service_account")
            node_id = associated_account(namespace, name)
            if not node_id:
                if WITHHELD not in (namespace, name):
                    self.record_gap(
                        address,
                        ASSOCIATION_UNRESOLVED,
                        "The association does not name a service account",
                    )
                return
            self.name(Node(node_id, NodeType.IDENTITY, name, {}))
            for argument in ("role_arn", "target_role_arn"):
                workload(node_id, ASSOCIATION_REASON, field(argument, target=ROLE))
        elif resource_type == "aws_iam_role_policy_attachment":
            self.attachments.append(
                (
                    address,
                    evidence,
                    field("role", target=ROLE),
                    field("policy_arn", target=POLICY),
                )
            )
        else:
            name = field("name", report=False)
            known = name if isinstance(name, str) and name else None
            self.inline.append(
                (
                    address,
                    evidence,
                    # The resource identifies the node. The name is unique
                    # per role only.
                    f"boundary:iam_policy_inline:{label}",
                    known or label,
                    known,
                    self.document(address, document("policy")),
                    field("role", target=ROLE),
                )
            )

    def document(self, address: str, value: object) -> dict:
        """Node metadata for a planned policy document."""
        if value is WITHHELD or value is None or value == "":
            return {}
        # A planned document is JSON. Nothing in a plan is left to evaluate,
        # so a value that reads as an expression is not a document.
        metadata, evaluated = policy_metadata(
            value, PolicySources(), is_role=lambda item: bool(_planned_role(item))
        )
        if not evaluated:
            self.record_gap(
                address,
                "terraform.iam_policy_unresolved",
                "IAM policy document cannot be evaluated from the plan",
            )
        return metadata

    def block_roles(
        self,
        address: str,
        values: dict,
        masks: tuple,
        reference: Callable[..., Planned | None],
    ) -> list:
        """The role in each pod identity association of an add-on."""
        marks = [_mark(mask, ADDON_BLOCK) for mask in masks]
        if any(marked(mark) and not isinstance(mark, list) for mark in marks):
            self.record_gap(
                address,
                UNAVAILABLE,
                f"Planned field {ADDON_BLOCK} is unknown or sensitive",
            )
            return [WITHHELD]
        listed = values.get(ADDON_BLOCK)
        blocks = _records([] if listed is None else listed, f"add-on {ADDON_BLOCK}")
        roles: list = []
        for index, block in enumerate(blocks):
            block_masks = tuple(_entry(mark, index) for mark in marks)
            if not any(_field_marked(mask, "role_arn") for mask in block_masks):
                roles.append(block.get("role_arn"))
                continue
            found = reference(
                ROLE,
                "role_arn",
                block_masks,
                # The provider sorts the blocks, and no cluster has two
                # associations of one service account.
                lambda written, block=block: _written_block(
                    written, ADDON_BLOCK, "service_account", block, len(blocks)
                ),
                (ADDON_BLOCK,),
            )
            if found is None:
                self.record_gap(
                    address,
                    UNAVAILABLE,
                    f"Planned field {ADDON_BLOCK}.role_arn is unknown or sensitive",
                )
            roles.append(found or WITHHELD)
        return roles

    def blocks(
        self,
        address: str,
        values: dict,
        masks: tuple,
        problem: str,
        from_blocks: Callable[[str], dict[str, str]],
    ) -> list[tuple[str, dict]]:
        """The inline policies in the blocks of a role: (name, metadata).

        problem is the gap to report where all of them are unknown, or "".
        """
        field = "inline_policy"
        marks = [_mark(mask, field) for mask in masks]
        if any(marked(mark) and not isinstance(mark, list) for mark in marks):
            if problem:
                self.record_gap(address, UNAVAILABLE, problem)
            return []
        listed = values.get(field)
        if listed is None:
            return []
        result = []
        for index, block in enumerate(_records(listed, f"role {field}")):
            block_masks = [_entry(mark, index) for mark in marks]
            withheld = {
                part: any(_field_marked(mask, part) for mask in block_masks)
                for part in ("name", "policy")
            }
            name, policy = block.get("name"), block.get("policy")
            if withheld["name"]:
                self.record_gap(
                    address,
                    UNAVAILABLE,
                    f"Planned field {field}.name is unknown or sensitive",
                )
            elif not withheld["policy"] and (policy is None or policy == ""):
                # An empty block declares that the role has no inline policy.
                continue
            elif not isinstance(name, str) or not name:
                self.record_gap(
                    address,
                    "terraform.plan_value_unmodeled",
                    f"Planned {field} block has a policy and no name",
                )
            elif withheld["policy"] and name in (texts := from_blocks(field)):
                result.append((name, self.document(address, texts[name])))
            elif withheld["policy"]:
                self.record_gap(
                    address,
                    UNAVAILABLE,
                    f"Planned field {field}.policy is unknown or sensitive",
                )
                result.append((name, {}))
            else:
                result.append((name, self.document(address, policy)))
        return result

    def find(self, kind: str, value: object) -> tuple[str, Node | None, str]:
        """The node that a planned name or ARN stands for.

        Returns the node ID, the node to add where the plan only names the
        role or policy, and what is wrong where the value does not resolve.
        A resource of the plan is found by its ARN, or by its name while its
        ARN is not known yet. The account of such an ARN is not checked.
        """
        if isinstance(value, Planned):
            node_id = self.resources.get(value.address, "")
            problem = "" if node_id else f"the plan holds no values for {value.address}"
            return node_id, None, problem
        plural, prefix, node_type, pattern = NAMED[kind]
        name = literal_name(value, pattern) if value else ""
        if not name:
            return "", None, f"the value names no {kind}"
        planned = self.named[kind]
        matches = [node_id for node_id, _, arn in planned if arn == value]
        if not matches and AWS_MANAGED_POLICY not in value:
            # A bare name says nothing about an ARN, so it cannot differ.
            bare = pattern.search(value) is None
            matches = [
                node_id
                for node_id, known, arn in planned
                if known == name and (bare or not isinstance(arn, str))
            ]
        if len(matches) > 1:
            return "", None, f"{len(matches)} {plural} of the plan are named {name}"
        if matches:
            return matches[0], None, ""
        named = literal_policy_name(value, name) if kind == "policy" else name
        node_id = f"{prefix}{named}"
        if node_id in self.declared:
            # The resource of that label is another role or policy.
            return (
                "",
                None,
                f"the {kind} {name} is not in the plan and shares its node ID "
                "with a planned resource",
            )
        metadata = named_policy_metadata(value) if kind == "policy" else {}
        return node_id, Node(node_id, node_type, name, metadata), ""

    def relate(self) -> list[Edge]:
        """The relationships of the plan, once every resource is read."""
        for address, evidence, role, policy in self.attachments:
            self.attach(address, evidence, policy, role=role)

        for role_id, address, boundary in self.boundaries:
            self.limit(role_id, address, boundary)

        # (role node, name) of each inline policy that has its own resource
        separate: set[tuple[str, str]] = set()
        for address, evidence, node_id, name, known, metadata, role in self.inline:
            if role is WITHHELD:
                continue
            role_id, named, problem = self.find("role", role)
            if problem:
                self.record_gap(
                    address,
                    "terraform.iam_inline_role_unresolved",
                    f"Inline policy role is unresolved: {problem}",
                )
                continue
            self.name(named)
            if known:
                separate.add((role_id, known))
            self.inline_policy(role_id, node_id, name, metadata, evidence)

        for role in self.roles:
            role_id, label, address, evidence, managed, blocks, name, filled = role
            self.trust(role_id, address, evidence)
            if "managed_policy_arns" in filled and _string_list(managed):
                managed = [
                    arn
                    for arn in managed
                    if not self.detached("aws_iam_role_policy_attachment", name, arn)
                ]
            blocks = self.left_blocks(address, name, blocks, filled)
            unread = []
            if managed is WITHHELD or managed is None:
                pass
            elif not isinstance(managed, list) or not all(
                isinstance(arn, (str, Planned)) for arn in managed
            ):
                self.record_gap(
                    address,
                    "terraform.plan_value_unmodeled",
                    "Planned field managed_policy_arns is not a list of ARNs",
                )
            else:
                unread = [
                    arn
                    for arn in managed
                    if not self.attach(address, evidence, arn, role_id=role_id)
                    and isinstance(arn, str)
                ]
            if unread:
                self.nodes[role_id].metadata["unmodeled_policies_sha256"] = (
                    unread_policies_hash({"managed_policy_arns": unread})
                )
            for name, metadata in blocks:
                # For a role that exists, the provider lists every inline
                # policy that the role has, those of separate resources too.
                if (role_id, name) not in separate:
                    self.inline_policy(
                        role_id,
                        f"boundary:iam_policy_inline:{label}:{name}",
                        name,
                        metadata,
                        evidence,
                    )

        for node_id, address, evidence, reason, value, profile in self.workloads:
            if value is WITHHELD or not value:
                continue
            problem = ""
            if profile:
                roles = [
                    role
                    for profile_address, name, role in self.profiles
                    if value in (name, Planned(profile_address))
                ]
                if isinstance(value, Planned):
                    value = value.address
                if not isinstance(value, str):
                    problem = "the value names no instance profile"
                elif not roles:
                    problem = f"the instance profile {value} is not in the plan"
                elif len(roles) > 1:
                    problem = (
                        f"{len(roles)} instance profiles of the plan are named {value}"
                    )
                elif roles[0] is WITHHELD:
                    problem = (
                        f"the role of the instance profile {value} is unknown "
                        "or sensitive"
                    )
                elif not roles[0]:
                    continue
                else:
                    value = roles[0]
            named = None
            if not problem:
                role_id, named, problem = self.find("role", value)
            if problem:
                self.record_gap(
                    address,
                    "terraform.workload_role_unresolved",
                    f"Workload IAM role is unresolved: {problem}",
                )
                continue
            self.name(named)
            self.edge(node_id, role_id, EdgeType.ASSUMES_IDENTITY, evidence, reason)
        return list(self.edges.values())

    def limit(self, role_id: str, address: str, boundary: object) -> None:
        """Record the policy of the plan that is the boundary of a role."""
        node_id, named, problem = self.find("policy", boundary)
        if node_id and named is None and not problem:
            self.nodes[role_id].metadata["permissions_boundary_policy"] = node_id
        elif isinstance(boundary, Planned):
            self.record_gap(
                address,
                UNAVAILABLE,
                "Planned field permissions_boundary is unknown or sensitive",
            )

    def trust(self, role_id: str, address: str, evidence: list[Evidence]) -> None:
        """Relate a role to the roles of the plan that may assume it.

        A role that has an ARN is found by all of it: another account can have
        a role of the same name.
        """
        statements = self.nodes[role_id].metadata.get("policy_statements")
        for value in assuming_principals({"Statement": statements}):
            if planned := _planned_role(value):
                other, _, problem = self.find("role", planned)
                if problem:
                    self.record_gap(
                        address,
                        "terraform.iam_policy_unresolved",
                        f"The trust policy names a role, and {problem}",
                    )
            else:
                named = self.named["role"]
                other = next(
                    (item for item, _, arn in named if arn and arn == value), ""
                )
            if other and other != role_id:
                self.edge(
                    other, role_id, EdgeType.ASSUMES_IDENTITY, evidence, TRUST_REASON
                )

    def name(self, node: Node | None) -> None:
        """Add the node of a role or policy that the plan only names."""
        if node is not None:
            self.nodes.setdefault(node.id, node)

    def edge(self, source, target, edge_type, evidence, reason) -> None:
        edge = Edge(
            from_node=source,
            to_node=target,
            type=edge_type,
            evidence=evidence,
            reason=reason,
        )
        # The first resource that declares a relationship is its evidence.
        self.edges.setdefault(edge_key(edge), edge)

    def inline_policy(self, role_id, node_id, name, metadata, evidence) -> None:
        self.nodes[node_id] = Node(node_id, NodeType.BOUNDARY, name, metadata, evidence)
        self.documents[node_id] = evidence
        self.edge(
            role_id,
            node_id,
            EdgeType.CROSSES_BOUNDARY,
            evidence,
            "IAM inline role policy",
        )

    def grant(
        self, declared: list[Declared], connectable: list[Database]
    ) -> list[Edge]:
        """What the policy documents allow on the datastores of the plan.

        A trust policy says who may use a role and grants nothing on a
        datastore, so the documents of the roles themselves are not read.
        """
        edges = []
        declarations = Declarations(declared, by_address=True)
        databases = Databases(connectable, by_address=True)
        documents = [
            (node_id, self.nodes[node_id].metadata.get("policy_statements"), evidence)
            for node_id, evidence in self.documents.items()
        ] + [
            (node_id, statements, evidence)
            for node_id, (statements, evidence) in self.managed.items()
        ]
        for node_id, statements, evidence in documents:
            found = policy_grants(statements, declarations, databases)
            for named in found.named.values():
                self.name(named)
            edges.extend(grant_edges(node_id, evidence, found))
            for message in gap_messages(found):
                self.record_gap(evidence[0].resource_name, UNRESOLVED, message)
        return edges

    def attach(
        self,
        address: str,
        evidence: list[Evidence],
        policy: object,
        role: object = None,
        role_id: str = "",
    ) -> bool:
        """Relate a role to a managed policy. False when an end is unresolved.

        role_id is the node of the role when the role itself lists the
        policy, and the role is otherwise the role argument of an attachment.
        """
        ends = {"role": role_id} if role_id else {}
        # A role or policy that the plan only names becomes a node when both
        # ends resolve, so half of an unresolved grant leaves no trace.
        named = []
        for kind, value in (("role", role), ("policy", policy)):
            if kind in ends or value is WITHHELD:
                continue
            node_id, node, problem = self.find(kind, value)
            if problem:
                self.record_gap(
                    address,
                    "terraform.iam_attachment_unresolved",
                    f"IAM policy attachment {kind} is unresolved: {problem}",
                )
                continue
            ends[kind] = node_id
            named.append(node)
        if len(ends) < 2:
            return False
        for node in named:
            self.name(node)
        if allowed := managed_policy_statements(policy):
            self.managed.setdefault(ends["policy"], (allowed, evidence))
        self.edge(
            ends["role"],
            ends["policy"],
            EdgeType.CROSSES_BOUNDARY,
            evidence,
            "IAM role policy attachment",
        )
        return True


def parse_terraform_plan(
    path: Path, configuration: PlanConfiguration | None = None
) -> BoundaryGraph:
    """Read the AWS network and IAM fields of a Terraform show -json plan.

    configuration is the directory that the plan was made from, for what a
    plan leaves out.
    """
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
    if not isinstance(root, dict) or (
        "resource_changes" not in data and _resources(root)
    ):
        raise ValueError(
            "Expected a Terraform plan with planned_values and resource_changes"
        )
    # Terraform leaves the key out of a plan that has nothing in it.
    resource_changes = _records(data.get("resource_changes", []), "resource_changes")

    changes = {}
    for change in resource_changes:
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
    # Address of each planned security group -> its node ID.
    groups_by_address: dict[str, str] = {}
    rules: list[dict] = []
    lb_edges: list[Edge] = []
    # (node ID, address, evidence, provider IDs of its security groups)
    memberships: list[tuple[str, str, list[Evidence], list]] = []
    # The same for what is no datastore, and whether it has a public address.
    members: list[tuple[str, str, Evidence, list, bool | None]] = []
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

    iam = _PlannedIam(nodes, record_gap)
    detached_rules = DetachedRules()
    for change in resource_changes:
        # Not a resource that Terraform forgets, which stays as it is. One that
        # is created again has what it is then in the planned values.
        actions = change["change"].get("actions")
        if change.get("deposed") is not None or not isinstance(actions, list):
            continue
        before = change["change"].get("before")
        if "delete" in actions:
            iam.destroy(change.get("type"), before)
        if "delete" in actions or "update" in actions:
            detached_rules.add(change.get("type"), before)
    # The buckets and tables of the plan, which IAM alone reaches.
    granted: list[Declared] = []
    connectable: list[Database] = []
    # What is behind each proxy and endpoint, and the datastores by address
    # and by the name that such a resource has for them.
    fronts: list[Front] = []
    datastore_at: dict[str, str] = {}
    named_nodes: dict[tuple[str, str], list[str]] = {}
    # The domains of the plan, and the access policies that are resources of
    # their own. A policy can come before its domain.
    domains: list[dict] = []
    domain_policies: list[dict] = []
    collection_policies = Policies()
    # The ID of each VPC endpoint of OpenSearch Serverless -> its node.
    vpc_endpoints: dict[str, str] = {}
    # Who the policies and the ACLs of buckets and tables let in, each added
    # once the names of the buckets and tables are known.
    access = ResourceAccess()
    # (what it applies to, address, the value that names it, what to do with
    # the target)
    named_targets: list[tuple[PolicyOf, str, object, Callable]] = []
    resources = _resources(root, data.get("configuration"))

    def unknown_attribute(address: str, attribute: str) -> bool:
        mask = changes.get(address, {}).get("after_unknown")
        return _mark(mask, attribute) is True

    documents = None
    if configuration is not None:
        documents = PlanDocuments(
            configuration,
            data.get("variables"),
            _known_values(resources, changes, data.get("prior_state")),
            {
                address: change.get("after_sensitive")
                for address, change in changes.items()
            },
        )
    references = PlanReferences(
        unknown_attribute, configuration.refers_plainly if configuration else None
    )
    for resource, module in resources:
        if isinstance(resource.get("address"), str) and resource.get("mode") != "data":
            kind, name = resource.get("type"), resource.get("name")
            references.add(
                resource["address"],
                kind,
                name,
                module,
                lambda: _expressions(_configured(module.written, kind, name)),
            )

    def planned_policy(resource: dict, change: dict, module: Module) -> bool:
        """Whether a resource of an unevaluated type writes an access policy.

        AWS gives some resources a policy that nobody wrote, and a plan shows
        it. So the configuration decides, where the plan holds it.
        """
        kind = resource["type"]
        expressions = _expressions(_configured(module.written, kind, resource["name"]))
        if expressions is not None:
            written = {
                name: not _unwritten(expressions, name) for name in POLICY_ARGUMENTS
            }
            return writes_policy(kind, written)
        values = resource.get("values")
        planned = {
            name: _mark(change.get("after_unknown", {}), name) is True
            or (isinstance(values, dict) and values.get(name))
            for name in POLICY_ARGUMENTS
        }
        return writes_policy(kind, planned)

    # What says who a Google or an Azure identity lets in.
    bound: list[PlannedResource] = []
    for resource, module in resources:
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
        if resource_type in (*TARGETS, CREDENTIAL, GOOGLE_ACCOUNT, AZURE_IDENTITY):
            bound.append(
                PlannedResource(
                    address,
                    resource_type,
                    partial(_known_value, resource, changes.get(address, {})),
                    partial(
                        _referred,
                        references,
                        address,
                        _expressions(_configured(module.written, resource_type, name)),
                    ),
                )
            )
        if resource_type not in PLAN_TYPES:
            unmodeled += 1
            if resource_type.startswith(("aws_iam_", "aws_vpc_security_group_")):
                record_gap(
                    address,
                    "terraform.plan_resource_unmodeled",
                    "This resource type is not evaluated in a plan",
                )
            else:
                message = unevaluated(
                    resource_type,
                    planned_policy(resource, changes.get(address, {}), module),
                )
                if message:
                    record_gap(address, "terraform.resource_type_unmodeled", message)
            if resource_type not in PARTIAL_TYPES:
                continue

        change = changes.get(address, {})
        values = resource.get("values")
        if (
            "values" not in resource
            and change.get("after") == {}
            and isinstance(change.get("after_unknown"), dict)
        ):
            # Terraform leaves the values out when it knows none of them.
            values = {}
        if not isinstance(values, dict):
            record_gap(
                address,
                "terraform.plan_values_unavailable",
                "Planned resource values are unavailable",
            )
            continue
        masks = (
            change.get("after_unknown", {}),
            change.get("after_sensitive", {}),
            resource.get("sensitive_values", {}),
        )
        actions = change.get("actions")
        created = isinstance(actions, list) and "create" in actions
        configured = _configured(module.written, resource_type, name)
        expressions = _expressions(configured)

        def reference(
            target: Target,
            argument: str,
            holder: tuple = masks,
            within: Callable[[dict], dict] = lambda written: written,
            block: tuple[str, ...] = (),
        ) -> Planned | None:
            """The planned resource that an unknown argument stands for.

            For an argument of a block, holder has the masks of the block,
            within gives what the configuration writes for it, and block is
            its type.
            """
            unknown, *sensitive = holder
            if _mark(unknown, argument) is not True or any(
                _field_marked(mask, argument) for mask in sensitive
            ):
                return None
            return references.follow(
                address,
                within(expressions or {}).get(argument),
                target,
                () if argument in LISTS else (*block, argument),
            )

        def lists_one(*path: str) -> bool:
            return configuration is not None and configuration.lists_one(
                module.calls, resource_type, name, *path
            )

        def generates(block: str) -> bool | None:
            if configuration is None:
                return None
            return configuration.generates(module.calls, resource_type, name, block)

        def unlisted(block: str) -> str:
            """Why an unknown block that the configuration section does not
            list is a gap, or "" where nothing writes it.

            A dynamic block is not listed. For a resource that exists the
            provider keeps the blocks that it has, so an unknown one is
            written. For a new resource only the files can tell.
            """
            generated = generates(block) if configuration is not None else not created
            if generated is None:
                return (
                    f"Planned field {block} is unknown, and the role is not in the "
                    "configuration directory, so whether a dynamic block writes it "
                    "is not known"
                )
            return f"Planned field {block} is unknown or sensitive" if generated else ""

        def from_files(argument: str, in_part: bool = True) -> str | None:
            """The policy document of an argument that is unknown until
            apply, or None where the files do not show it. in_part is whether
            a document counts that was not resolved as a whole."""
            unknown, *sensitive = masks
            if (
                documents is None
                or _mark(unknown, argument) is not True
                or any(_field_marked(mask, argument) for mask in sensitive)
            ):
                return None
            found = documents.document(
                module, resource_type, name, references.planned[address][2], argument
            )
            if found is None or not (found[1] or in_part):
                return None
            if not found[1]:
                record_gap(address, UNAVAILABLE, READ_IN_PART.format(argument))
            return found[0]

        def from_blocks(block: str) -> dict[str, str]:
            """The same for the policies in the blocks of a resource."""
            if documents is None or any(
                _field_marked(mask, block) for mask in masks[1:]
            ):
                return {}
            found = documents.blocks(
                module, resource_type, name, references.planned[address][2], block
            )
            return {
                label: text for label, (text, complete) in found.items() if complete
            }

        def available(
            field: str, *, diagnostic: bool = True, target: Target | None = None
        ):
            if any(_field_marked(mask, field) for mask in masks):
                if target and (found := reference(target, field)):
                    return found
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
                if isinstance(value, Planned):
                    result[field] = value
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

        def inline_peer(direction: str) -> tuple[list[bool], Planned] | None:
            """The group that the inline rules of a direction refer to, and
            which of them have peers that are unknown.

            The configuration section lists the references of all the blocks
            together, so they have to name one group between them, and
            nothing but the peers may be unknown.
            """
            unknown, *sensitive = masks
            marks, blocks = _mark(unknown, direction), values.get(direction)
            if (
                any(_field_marked(mask, direction) for mask in sensitive)
                or not isinstance(marks, list)
                or not isinstance(blocks, list)
                or len(marks) != len(blocks)
            ):
                return None
            withheld = []
            for mark in marks:
                peers = _mark(mark, PEERS)
                rest = mark | {PEERS: None} if isinstance(mark, dict) else mark
                if marked(rest) or (marked(peers) and peers is not True):
                    return None
                withheld.append(peers is True)
            expression = (expressions or {}).get(direction)
            found = references.follow(address, expression, GROUP)
            # A reference is listed once for each block that is written out,
            # and what a dynamic block refers to is left out.
            if not found:
                return None
            listed = expression["references"]
            if listed.count(max(listed, key=len)) != sum(withheld):
                return None
            return withheld, found

        def filled_in(field: str) -> bool:
            """Whether an unknown argument is one that the configuration of a
            new resource does not write, so that it gets its default."""
            unknown, *withheld = (_field_marked(mask, field) for mask in masks)
            return (
                created
                and unknown
                and not any(withheld)
                and _unwritten(expressions, field)
            )

        def listed_groups(
            holder: dict,
            holder_masks: Sequence[object],
            argument: str,
            field: str,
            holder_expressions: object,
        ) -> tuple[list, bool]:
            """The security groups that an argument lists, and whether they
            are known. field is its name in a message, and holder_expressions
            what the configuration writes for the block that holds it."""
            if any(_field_marked(mask, argument) for mask in holder_masks):
                unknown, *sensitive = holder_masks
                others = _others(holder.get(argument), _mark(unknown, argument))
                found = None
                if (
                    (others is not None or _mark(unknown, argument) is True)
                    and isinstance(holder_expressions, dict)
                    and not any(_field_marked(mask, argument) for mask in sensitive)
                ):
                    found = references.follow(
                        address,
                        holder_expressions.get(argument),
                        GROUP,
                    )
                message = f"Planned field {field} is unknown or sensitive"
                if found:
                    message = _open_list(field, found)
                if not found or (others is None and not lists_one(*field.split("."))):
                    record_gap(address, "terraform.plan_value_unavailable", message)
                return [found, *(others or [])] if found else [], False
            listed = holder.get(argument)
            if listed is not None and not _string_list(listed):
                record_gap(
                    address,
                    "terraform.plan_value_unmodeled",
                    f"Planned field {field} is not a list of IDs",
                )
                return [], False
            return listed or [], True

        def member_groups() -> list:
            """The security groups that this resource is in."""
            block, arguments = GROUPS_OF[resource_type]
            if not block:
                found: list = []
                for argument in arguments:
                    if _field_marked(masks[0], argument) and filled_in(argument):
                        # The default group, which nothing here is in.
                        continue
                    found += listed_groups(
                        values, masks, argument, argument, expressions
                    )[0]
                    if found:
                        # AWS repeats the groups of an instance by their names.
                        break
                return found
            if any(_mark(mask, block) is True for mask in masks):
                record_gap(
                    address,
                    "terraform.plan_value_unavailable",
                    f"Planned field {block} is unknown or sensitive",
                )
                return []
            blocks = values.get(block)
            written = (expressions or {}).get(block)
            return [
                group
                for index, holder in enumerate(blocks or [])
                if isinstance(blocks, list) and isinstance(holder, dict)
                for argument in arguments
                for group in listed_groups(
                    holder,
                    [_entry(_mark(mask, block), index) for mask in masks],
                    argument,
                    f"{block}.{argument}",
                    (
                        written[index]
                        if isinstance(written, list) and len(written) == len(blocks)
                        else None
                    ),
                )[0]
            ]

        def planned_open() -> bool:
            """Whether this resource says that everyone reaches it."""
            if not any(
                _field_marked(mask, name)
                for mask in masks
                for name in ("authorization_type", CLUSTER_BLOCK)
            ):
                return is_open(resource_type, values)
            # The provider fills in the ranges of a new cluster that writes
            # none, and nothing else in the block may be unknown.
            unknown, *sensitive = masks
            entry = _entry(_mark(unknown, CLUSTER_BLOCK), 0)
            blocks = values.get(CLUSTER_BLOCK)
            written = (expressions or {}).get(CLUSTER_BLOCK)
            if (
                any(_field_marked(mask, CLUSTER_BLOCK) for mask in sensitive)
                or not isinstance(entry, dict)
                or _field_marked(entry, "endpoint_public_access")
                or not isinstance(blocks, list)
                or not blocks
                or not isinstance(blocks[0], dict)
            ):
                return False
            if _field_marked(entry, CLUSTER_RANGES) and not (
                created
                and isinstance(written, list)
                and len(written) == 1
                and _unwritten(_as_expressions(written[0]), CLUSTER_RANGES)
            ):
                return False
            return is_open(resource_type, values)

        def planned_setting(setting: PublicSetting) -> ExposureState | None:
            """Whether a setting puts this datastore on the internet."""
            found = _planned_at(values, masks, setting.path)
            if any(setting.is_public(value) for value in found):
                return ExposureState.PUBLIC
            if WITHHELD in found:
                sensitive = WITHHELD in _planned_at(values, masks[1:], setting.path)
                if sensitive or not (
                    (created and setting.refused_when_new)
                    or (len(setting.path) == 1 and filled_in(setting.field))
                ):
                    record_gap(
                        address,
                        "terraform.plan_value_unavailable",
                        f"Planned field {setting.field} is unknown or sensitive",
                    )
                    return ExposureState.UNKNOWN
            if all(value is WITHHELD or setting.is_private(value) for value in found):
                return None
            record_gap(
                address,
                "terraform.plan_value_unmodeled",
                f"Planned field {setting.field} does not say whether the "
                "datastore is public",
            )
            return ExposureState.UNKNOWN

        def planned_login() -> tuple[bool | None, tuple[str, str, str]]:
            """Whether this domain demands a login, and the gap where that
            is not known."""
            unknown, *withheld = (_mark(mask, LOGIN_BLOCK) for mask in masks)
            enabled = _planned_at(values, masks, LOGIN)
            anonymous = _planned_at(values, masks, ANONYMOUS)
            listed = (expressions or {}).get(LOGIN_BLOCK)
            # The provider fills in what the configuration of a new domain
            # leaves out, which is that no login is asked for and, with the
            # block, that nobody gets past it.
            if created and not any(map(marked, withheld)):
                if unknown is True and _unwritten(expressions, LOGIN_BLOCK):
                    enabled = []
                elif (
                    isinstance(listed, list)
                    and len(listed) == 1
                    and isinstance(listed[0], dict)
                    and _unwritten(listed[0], ANONYMOUS[-1])
                ):
                    anonymous = [item for item in anonymous if item is not WITHHELD]
            if WITHHELD in enabled + anonymous:
                gap = (
                    "terraform.plan_value_unavailable",
                    f"Planned field {LOGIN_BLOCK} is unknown or sensitive",
                )
            else:
                gap = UNDECIDED, LOGIN_NOT_KNOWN
            return demands_login(enabled, anonymous), (address, *gap)

        def access_policy(optional: bool) -> tuple[list, list]:
            """The access policy that this resource plans: what it lets in,
            for decide, and what to hash. Both are empty without a policy."""
            unknown, *withheld = (
                _field_marked(mask, POLICY_ARGUMENT) for mask in masks
            )
            if (
                optional
                and unknown
                and not any(withheld)
                and _unwritten(expressions, POLICY_ARGUMENT)
            ):
                # The configuration writes no policy, and the provider reads
                # back what the new domain has, which is none.
                return [], []
            text = from_files(POLICY_ARGUMENT)
            if text is None and (unknown or any(withheld)):
                return [
                    (
                        address,
                        None,
                        "terraform.plan_value_unavailable",
                        f"Planned field {POLICY_ARGUMENT} is unknown or sensitive",
                    )
                ], []
            value = values.get(POLICY_ARGUMENT) if text is None else text
            if optional and value in (None, ""):
                return [], []
            document = planned_document(value)
            state, cause = admitted(document)
            return [(address, state, UNDECIDED, cause)], [
                value if document is None else document
            ]

        def writes(field: str) -> bool:
            """Whether an argument is written, and not one that the provider
            reads back from what exists."""
            return expressions is None or not _unwritten(expressions, field)

        def resource_access(owner: str, source: list[Evidence]) -> None:
            """Record the policy, the ACL, or the block that this is or has.

            What is recorded is added after the last resource is read, so the
            address and the evidence are arguments here.
            """
            # One provider is one account.
            account = str(configured.get("provider_config_key"))
            if resource_type in (BLOCK, ACCOUNT_BLOCK):
                # The account that is named can be another one.
                certain = resource_type == BLOCK or not writes("account_id")
                switches: dict = {}
                known = {}
                for argument in BLOCK_ARGUMENTS:
                    if any(_field_marked(mask, argument) for mask in masks):
                        switches[argument] = (
                            UNAVAILABLE,
                            f"Planned field {argument} is unknown or sensitive",
                        )
                    elif values.get(argument) is not None:
                        value = known[argument] = values[argument]
                        if not isinstance(value, bool):
                            switches[argument] = (
                                "terraform.plan_value_unmodeled",
                                f"Planned field {argument} is not boolean",
                            )
                        elif value and not certain:
                            switches[argument] = UNDECIDED, MAY_NOT_APPLY
                        else:
                            switches[argument] = value
                if resource_type == ACCOUNT_BLOCK:
                    access.add_account_block(account, owner, switches)
                else:
                    add_to_target(
                        lambda target: access.add_block(target, owner, switches, known)
                    )
                return
            own = resource_type == BUCKET
            policy = POLICY_OF.get(resource_type, OF_BUCKET).document
            if resource_type in POLICY_OF or (own and expressions and writes(policy)):
                text = from_files(policy)
                withheld = text is None and any(
                    _field_marked(mask, policy) for mask in masks
                )
                value = (
                    None if withheld else values.get(policy) if text is None else text
                )
                metadata, _ = policy_metadata(value, PolicySources())
                # The flags are of a policy that a role has.
                metadata.pop("privileges", None)
                gap = (
                    UNAVAILABLE,
                    f"Planned field {policy} is unknown or sensitive",
                )
                add_to_target(
                    lambda target: access.add_policy(
                        target,
                        owner,
                        source,
                        account,
                        planned_document(value),
                        metadata,
                        named_principal,
                        gap if withheld else None,
                    )
                )
            paths = [
                path
                for path in (CANNED, BUCKET_GRANTEES if own else GRANTEES)
                if writes(path[0]) and (expressions or not own)
            ]
            if resource_type == ACL or (own and paths):
                found = [_planned_at(values, masks, path) for path in paths]
                listed = [value for part in found for value in part]
                written = {
                    path[0]: values.get(path[0])
                    for path in paths
                    if values.get(path[0]) is not None
                }
                acl_gap = (
                    (UNAVAILABLE, "Planned ACL is unknown or sensitive")
                    if WITHHELD in listed
                    else None
                )
                # A canned ACL and a group are never the same text.
                public = public_acl(listed, listed)
                add_to_target(
                    lambda target: access.add_acl(
                        target, owner, source, account, public, written, acl_gap
                    )
                )

        def front(node_id: str) -> None:
            """What this proxy target or endpoint says is behind it."""
            stated = {
                named.argument: available(
                    named.argument,
                    diagnostic=False,
                    target=Target((named.resource_type,), named.attributes),
                )
                for named in named_arguments(resource_type)
            }
            fronts.append(Front(resource_type, node_id, evidence, address, stated))

        def add_to_target(add: Callable) -> None:
            """Do something once the bucket or table of this one is known."""
            if resource_type == BUCKET:
                named_targets.append((OF_BUCKET, address, Planned(address), add))
                return
            kind = POLICY_OF.get(resource_type, OF_BUCKET)
            argument = kind.argument
            wanted = Target(kind.resource_types, kind.attributes)
            named = available(argument, target=wanted)
            if named is not None or not any(
                _field_marked(mask, argument) for mask in masks
            ):
                # A masked one was reported by available().
                named_targets.append((kind, address, named, add))

        label = name if address == f"{resource_type}.{name}" else address
        evidence = [Evidence(file=path.name, resource_name=address)]
        if resource_type in IAM_TYPES:
            iam.read(
                resource_type,
                label,
                address,
                evidence,
                values,
                masks,
                expressions,
                generates,
                unlisted,
                reference,
                lists_one,
                from_files,
                from_blocks,
            )
            if resource_type in GROUPS_OF:
                node_id = f"{MEMBER_PREFIXES[resource_type]}{label}"
                given = None
                if resource_type == "aws_instance":
                    given = available(ADDRESS_ARGUMENT, diagnostic=False)
                    if _field_marked(masks[0], ADDRESS_ARGUMENT) and not filled_in(
                        ADDRESS_ARGUMENT
                    ):
                        given = WITHHELD
                    nodes[node_id].metadata.update(address_metadata(given))
                members.append(
                    (
                        node_id,
                        address,
                        evidence[0],
                        member_groups(),
                        resource_type == "aws_instance" and has_address(given),
                    )
                )
        elif resource_type in BASES:
            if planned_open():
                lb_edges.append(open_edge(resource_type, label, label, evidence, nodes))
        elif resource_type in ("aws_security_group", DEFAULT_GROUP_TYPE):
            prefix = (
                DEFAULT_GROUP_PREFIX
                if resource_type == DEFAULT_GROUP_TYPE
                else "boundary:"
            )
            node_id = f"{prefix}{label}"
            nodes[node_id] = Node(node_id, NodeType.BOUNDARY, label, {}, evidence)
            groups_by_address[address] = node_id
            provider_id = available("id", diagnostic=False)
            if isinstance(provider_id, str) and provider_id:
                ids.setdefault(provider_id, set()).add(node_id)
            # An instance outside a VPC of its own lists its groups by name.
            group_name = available("name", diagnostic=False)
            if isinstance(group_name, str) and group_name:
                ids.setdefault(group_name, set()).add(node_id)
            for direction in ("ingress", "egress"):
                if _mark(masks[0], direction) is True and filled_in(direction):
                    # A dynamic block shows as a rule with unknown fields, so
                    # nothing writes a rule, and a new group has none. The
                    # provider removes the egress rule that AWS adds.
                    continue
                peer = inline_peer(direction)
                inline = values[direction] if peer else available(direction)
                if inline is None:
                    continue
                inline = _records(inline, f"security-group {direction}")
                if _unwritten(expressions, direction):
                    generated = generates(direction)
                    left, removed = detached_rules.left(provider_id, direction, inline)
                    if generated is not True:
                        inline = left
                    if removed and generated is None:
                        record_gap(
                            address,
                            UNCONFIRMED,
                            f"A rule of {direction} is left out, because the plan "
                            "destroys or edits its resource. "
                            + PERHAPS_DYNAMIC.format("group"),
                        )
                if peer:
                    withheld, found = peer
                    inline = [
                        raw | {PEERS: None} if unknown else raw
                        for raw, unknown in zip(inline, withheld, strict=True)
                    ]
                    if not lists_one(direction, PEERS):
                        record_gap(
                            address,
                            "terraform.plan_value_unavailable",
                            _open_list(f"{direction}.{PEERS}", found),
                        )
                for index, raw in enumerate(inline):
                    rule = rule_values(raw)
                    if peer and withheld[index]:
                        rule["peer_security_groups"] = [found]
                    rules.append(
                        rule | {"type": direction, "security_group_node_id": node_id}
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
            members.append((node_id, address, evidence[0], member_groups(), False))
        elif resource_type in COLLECTION_TYPES:

            def withheld(field: str) -> tuple[str, str] | None:
                if not any(_field_marked(mask, field) for mask in masks):
                    return None
                return (
                    "terraform.plan_value_unavailable",
                    f"Planned field {field} is unknown or sensitive",
                )

            if resource_type == COLLECTION:
                node_id = f"datastore:{resource_type}:{label}"
                nodes[node_id] = Node(node_id, NodeType.DATASTORE, label, {}, evidence)
                stated = available("name", diagnostic=False)
                collection_policies.collections.append(
                    Collection(
                        address,
                        node_id,
                        stated if isinstance(stated, str) and stated else None,
                        evidence,
                        withheld("name"),
                    )
                )
                continue
            network = resource_type == SECURITY_POLICY
            if network and available("type", diagnostic=False) == ENCRYPTION:
                continue
            text = from_files("policy")
            value = available("policy", diagnostic=False) if text is None else text
            document = planned_document(value)
            (
                collection_policies.network if network else collection_policies.access
            ).append(
                Policy(
                    address,
                    document,
                    value if document is None else document,
                    withheld("policy") if text is None else None,
                    evidence,
                )
            )
        elif resource_type in GRANTED_TYPES:
            node_id = f"datastore:{resource_type}:{label}"
            nodes[node_id] = Node(node_id, NodeType.DATASTORE, label, {}, evidence)
            granted.append(
                Declared(
                    node_id,
                    resource_type,
                    GRANTED_TYPES[resource_type].stated(
                        lambda argument: available(argument, diagnostic=False)
                    ),
                    address,
                )
            )
            if resource_type == BUCKET:
                resource_access(address, evidence)
        elif resource_type in ACCESS_TYPES:
            resource_access(address, evidence)
        elif resource_type in POLICY_TYPES:
            named = not any(_field_marked(mask, NAME_ARGUMENT) for mask in masks)
            results, hashed = access_policy(optional=False)
            domain_policies.append(
                {
                    "type": POLICY_TYPES[resource_type],
                    # A masked name is reported here, and matches no domain.
                    "named": named,
                    "name": available(NAME_ARGUMENT),
                    "address": address,
                    "results": results,
                    "hashed": hashed,
                }
            )
        elif resource_type == PROXY_TARGET:
            front("")
        elif resource_type in DATASTORE_TYPES:
            kind = DATASTORE_TYPES[resource_type]
            if resource_type == VPC_ENDPOINT:
                endpoint_id = available("id", diagnostic=False)
                if not isinstance(endpoint_id, str):
                    # What a document that is read from the files calls it.
                    endpoint_id = f"${{{address}.id}}"
                vpc_endpoints[endpoint_id] = f"datastore:{resource_type}:{label}"
            node_id = f"datastore:{resource_type}:{label}"
            nodes[node_id] = Node(node_id, NodeType.DATASTORE, label, {}, evidence)
            datastore_at[address] = node_id
            if resource_type in NAME_ARGUMENTS:
                stated = available(NAME_ARGUMENTS[resource_type], diagnostic=False)
                if isinstance(stated, str):
                    named_nodes.setdefault((resource_type, stated), []).append(node_id)
            if resource_type in BEHIND_OF:
                front(node_id)
            if resource_type in DATABASE_TYPES:
                connectable.append(
                    database(
                        node_id,
                        resource_type,
                        address,
                        lambda argument: available(argument, diagnostic=False),
                    )
                )
            # What holds the groups argument: its values, their masks, the
            # name of the field in a message, and what the configuration
            # section holds for it.
            holders = [(values, masks, kind.groups, expressions)]
            # Whether the security groups that the datastore lists are known.
            known = True
            if kind.outside:
                results, hashed = access_policy(optional=True)
                login, unread = planned_login()
                domain = {
                    "type": resource_type,
                    "name": available(NAME_ARGUMENT, diagnostic=False),
                    "node_id": node_id,
                    "evidence": evidence,
                    "results": results,
                    "hashed": hashed,
                    "login": login,
                    "unread": unread,
                    "outside": False,
                }
                domains.append(domain)
            if kind.block:
                marks = [
                    mask.get(kind.block) if isinstance(mask, dict) else mask
                    for mask in masks
                ]
                blocks = values.get(kind.block)
                problem = None
                if any(
                    marked(mark) and not isinstance(mark, (dict, list))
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
                    known = False
                    blocks = []
                if problem and kind.outside:
                    lb_edges.append(
                        public_access_edge(
                            node_id,
                            ExposureState.UNKNOWN,
                            OUTSIDE_VPC_BASIS,
                            evidence,
                            nodes,
                            BLOCK_UNRESOLVED_BASIS,
                        )
                    )
                    continue
                if not blocks and kind.outside:
                    # Outside a VPC the access policy decides who is let in,
                    # once every policy resource of the plan is read.
                    domain["outside"] = True
                    continue
                listed_blocks = (expressions or {}).get(kind.block)
                if not isinstance(listed_blocks, list) or len(listed_blocks) != len(
                    blocks
                ):
                    # A dynamic block is left out, so they do not line up.
                    listed_blocks = [None] * len(blocks)
                holders = [
                    (
                        block,
                        [
                            (
                                mark[index]
                                if isinstance(mark, list) and index < len(mark)
                                else None
                            )
                            for mark in marks
                        ],
                        f"{kind.block}.{kind.groups}",
                        listed_blocks[index],
                    )
                    for index, block in enumerate(blocks)
                ]
            setting = kind.setting
            state = planned_setting(setting) if setting else None
            group_ids: list = []
            for holder, holder_masks, field, holder_expressions in holders:
                if state == ExposureState.PUBLIC and filled_in(field):
                    # Nothing fills in the groups of a cache outside a VPC.
                    continue
                ids_of, is_known = listed_groups(
                    holder, holder_masks, kind.groups, field, holder_expressions
                )
                group_ids += ids_of
                known = known and is_known
            if kind.group_names and values.get(GROUP_NAMES_ARGUMENT):
                # These are groups of ElastiCache, which the plan does not relate.
                group_ids.append("")
            if group_ids:
                memberships.append((node_id, address, evidence, group_ids))
            elif (
                known
                and in_default_group(kind, values)
                and state != ExposureState.PUBLIC
            ):
                record_gap(address, DEFAULT_GROUP, DEFAULT_GROUP_MESSAGE)
            if setting and state:
                lb_edges.append(
                    public_access_edge(
                        node_id,
                        state,
                        setting.basis,
                        evidence,
                        nodes,
                        setting.unresolved,
                    )
                )
            if not kind.public:
                continue
            if kind.unplanned_default and (
                filled_in(PUBLIC_ARGUMENT)
                or (
                    PUBLIC_ARGUMENT in values
                    and values[PUBLIC_ARGUMENT] is None
                    and not any(_field_marked(mask, PUBLIC_ARGUMENT) for mask in masks)
                )
            ):
                continue
            # An Aurora cluster has no public access of its own, and a plan
            # leaves the field unknown or unset for one. Its instances decide,
            # and they name the same engine.
            aurora = resource_type == "aws_rds_cluster" and is_aurora(
                available("engine", diagnostic=False)
            )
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
            rule = rule_values(
                {
                    key: available(
                        key, target=GROUP if key in GROUP_ID_FIELDS else None
                    )
                    for key in RULE_FIELDS
                }
            )
            if (direction := RULE_TYPES[resource_type]) is not None:
                rule["type"] = direction
            rules.append(rule)

    def resolve_group(provider_id: object) -> str:
        if isinstance(provider_id, Planned):
            return groups_by_address.get(provider_id.address, "")
        matches = ids.get(provider_id, set()) if isinstance(provider_id, str) else set()
        return next(iter(matches)) if len(matches) == 1 else ""

    for policy in domain_policies:
        if not policy["named"]:
            continue
        matched = [
            domain
            for domain in domains
            if domain["type"] == policy["type"]
            and domain["name"] is not None
            and domain["name"] == policy["name"]
        ]
        if not matched:
            record_gap(
                policy["address"],
                UNMATCHED,
                "The domain of this access policy is not in the plan",
            )
        for domain in matched:
            domain["results"].extend(policy["results"])
            domain["hashed"].extend(policy["hashed"])
    for domain in domains:
        if domain["hashed"]:
            nodes[domain["node_id"]].metadata[HASH] = policies_hash(domain["hashed"])
        if not domain["outside"]:
            continue
        decision = decide(domain["results"], domain["login"], domain["unread"])
        for owner, code, message in decision.gaps:
            record_gap(owner, code, message)
        lb_edges.append(
            public_access_edge(
                domain["node_id"],
                ExposureState.UNKNOWN if decision.gaps else ExposureState.PUBLIC,
                OUTSIDE_VPC_BASIS,
                domain["evidence"],
                nodes,
                decision.unresolved,
                decision.admits,
                decision.by_login,
            )
        )

    def named_principal(value: object) -> tuple[str, Node | None, str]:
        """The node of a principal that a statement names."""
        if planned := _planned_role(value):
            node_id, node, problem = iam.find("role", planned)
            return node_id, node, f"names a role, and {problem}" if problem else ""
        if isinstance(value, str) and ":role/" in value:
            node_id, node, problem = iam.find("role", value)
            return node_id, node, f"names a role, and {problem}" if problem else ""
        return outside_principal(value)

    for kind, address, value, add in named_targets:
        targets = access_targets(kind, value, granted)
        if not targets:
            record_gap(address, POLICY_UNRESOLVED, UNKNOWN_TARGET)
        for target in targets:
            add(target)
    lb_edges.extend(access.relate(nodes))
    for owner, code, message in access.gaps:
        record_gap(owner, code, message)

    edges = lb_edges + security_group_edges(rules, nodes, resolve_group, gaps)
    found_members = []
    for node_id, address, place, group_ids, public_address in members:
        groups = [resolve_group(group_id) for group_id in group_ids]
        if not all(groups):
            record_gap(address, MEMBER_UNRESOLVED, UNRESOLVED_MESSAGE)
        found_members.append(
            Member(node_id, place, tuple(filter(None, groups)), public_address)
        )
    edges.extend(member_edges(found_members, edges))
    edges.extend(iam.relate())
    edges.extend(iam.grant(granted, connectable))

    def behind_front(named: Named, value: object) -> str:
        """The one datastore that a front names, by address or by name."""
        if isinstance(value, Planned):
            return datastore_at.get(value.address, "")
        found = (
            named_nodes.get((named.resource_type, value), [])
            if isinstance(value, str)
            else []
        )
        return found[0] if len(found) == 1 else ""

    edges.extend(
        front_edges(
            fronts,
            [
                (node_id, address)
                for address, node_id in datastore_at.items()
                if node_id.startswith(f"datastore:{PROXY}:")
            ],
            behind_front,
            record_gap,
        )
    )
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

    def endpoint_groups(value: str) -> list[str]:
        """The security groups of a VPC endpoint that a network policy lists."""
        return [
            edge.from_node
            for edge in edges
            # Nothing but its groups is related to an endpoint.
            if edge.to_node == vpc_endpoints.get(value)
        ]

    edges.extend(collection_policies.relate(nodes, named_principal, endpoint_groups))
    for owner, code, message in collection_policies.gaps:
        record_gap(owner, code, message)
    behind = {resource["address"]: (resource, module) for resource, module in resources}

    @cache
    def content(address: str) -> str:
        """The digest of what the plan says of a resource."""
        if address not in behind:
            return ""
        resource, module = behind[address]
        change = changes.get(address, {})
        return planned_content(
            resource.get("values"),
            _expressions(
                _configured(module.written, resource["type"], resource["name"])
            ),
            change.get("after_unknown"),
            [change.get("after_sensitive"), resource.get("sensitive_values")],
        )

    declared = declared_in_plan(path.name, bound)
    projects = project_roles(declared)
    for node in projects.nodes:
        nodes.setdefault(node.id, node)
    edges.extend(projects.edges)
    coverage = ScanCoverage.collect(
        (path.name,),
        (
            replace(gap, content=content(gap.resource))
            for gap in without_settled(gaps, projects.settled)
        ),
        ("terraform-plan",),
        unmodeled - len(projects.settled),
    )
    return BoundaryGraph(
        list(nodes.values()),
        list({edge_key(edge): edge for edge in edges}.values()),
        coverage=coverage,
        bindings=account_bindings(declared) + credential_bindings(path.name, bound),
        moved=moved_in_plan(
            resource_changes,
            {address: resource["type"] for address, (resource, _) in behind.items()},
            nodes.values(),
        ),
    )
