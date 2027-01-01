import posixpath
import re
from collections.abc import Callable, Mapping
from dataclasses import replace
from functools import cache, partial
from typing import Any, Dict, List

import hcl2
from hcl2.utils import SerializationOptions

from boundarydiff.model.boundary import (
    BoundaryGraph,
    Edge,
    EdgeType,
    Evidence,
    Exposure,
    ExposureState,
    NetworkRule,
    Node,
    NodeType,
    Traffic,
)
from boundarydiff.model.coverage import CoverageGap, ScanCoverage
from boundarydiff.parsers import limits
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
    written_out,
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
from boundarydiff.parsers.domain_access import (
    ANONYMOUS,
    HASH,
    LOGIN,
    LOGIN_NOT_KNOWN,
    NAME_ARGUMENT,
    POLICY_ARGUMENT,
    POLICY_TYPES,
    UNDECIDED,
    UNMATCHED,
    admitted,
    decide,
    demands_login,
    policies_hash,
)
from boundarydiff.parsers.gap_content import Sources, digest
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
    Databases,
    database,
    policy_grants,
)
from boundarydiff.parsers.iam_datastores import (
    BUCKET,
    GRANTED_TYPES,
    LOOKED_UP_TYPES,
    NAME,
    RELATED_ARGUMENTS,
    UNRESOLVED,
    Declarations,
    Declared,
    container_name,
    gap_messages,
    grant_edges,
    passed_on,
    without_expressions,
)
from boundarydiff.parsers.iam_datastores import DATA_REFERENCE as DATA_LOOKUP
from boundarydiff.parsers.iam_policy import (
    MANAGED_ARN,
    TRUST_REASON,
    PolicySources,
    assuming_principals,
    literal_policy_name,
    managed_policy_privileges,
    managed_policy_statements,
    named_policy_metadata,
    own_policy_name,
    policy_metadata,
    read_document,
    read_policy_document,
    unread_policies_hash,
)
from boundarydiff.parsers.identity_bindings import (
    Binding,
    account_bindings,
    declared_in_source,
)
from boundarydiff.parsers.merged_documents import read_data_documents, read_policy_file
from boundarydiff.parsers.moved_resources import MovedBlocks
from boundarydiff.parsers.network_policy import range_state
from boundarydiff.parsers.open_endpoints import (
    BASES,
    DEFAULT_GROUP_PREFIX,
    is_open,
    open_edge,
)
from boundarydiff.parsers.open_endpoints import DEFAULT_GROUP as DEFAULT_GROUP_TYPE
from boundarydiff.parsers.plain import plain
from boundarydiff.parsers.resource_policy import (
    ACCESS_TYPES,
    ACCOUNT_BLOCK,
    ACL,
    BLOCK,
    BLOCK_ARGUMENTS,
    BUCKET_GRANTEES,
    CALLER_ID,
    CALLER_NAME,
    CANNED,
    FOR_SOME,
    GRANTEES,
    MAY_NOT_APPLY,
    OF_BUCKET,
    POLICY_OF,
    PRINCIPAL,
    UNKNOWN_TARGET,
    PolicyOf,
    ResourceAccess,
    named_datastore,
    outside_principal,
    public_acl,
    with_principals,
)
from boundarydiff.parsers.resource_policy import UNRESOLVED as POLICY_UNRESOLVED
from boundarydiff.parsers.rule_ports import rule_ports
from boundarydiff.parsers.rule_ranges import rule_ranges
from boundarydiff.parsers.source import (
    NO_EXCLUSIONS,
    PathExclusions,
    read_beside,
    source_readers,
)
from boundarydiff.parsers.terraform_datastores import (
    BLOCK_UNRESOLVED_BASIS,
    DATASTORE_TYPES,
    DEFAULT_GROUP,
    DEFAULT_GROUP_MESSAGE,
    GROUP_NAMES_ARGUMENT,
    OUTSIDE_VPC_BASIS,
    UNRESOLVED_BASIS,
    declared_public_access,
    declared_setting,
    in_default_group,
    is_generated,
    membership_edge,
    public_access_edge,
    setting_values,
)
from boundarydiff.parsers.terraform_expansion import (
    UNKNOWN,
    Instances,
    Values,
    expand,
)
from boundarydiff.parsers.terraform_instances import write_out
from boundarydiff.parsers.terraform_json import NotConfiguration, load_configuration
from boundarydiff.parsers.terraform_types import (
    SOURCE_TYPES,
    unevaluated,
    writes_policy,
)

HCL_OPTIONS = SerializationOptions(
    strip_string_quotes=True, explicit_blocks=False, with_comments=False
)
# Characters that Unicode gives no meaning.
PRIVATE_USE = range(0xE000, 0xF900)

ROLE_ARN_PATTERN = re.compile(r":role/(.+)$")
POLICY_ARN_PATTERN = re.compile(r":policy/(.+)$")


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _add_node(
    nodes_by_id: Dict[str, Node],
    node_id: str,
    node_type: NodeType,
    name: str,
    metadata: Dict[str, Any] = None,
) -> None:
    if node_id not in nodes_by_id:
        nodes_by_id[node_id] = Node(
            id=node_id, type=node_type, name=name, metadata=metadata or {}
        )


# The HCL parser returns an expression as ${...} and a quoted string bare, so
# a literal is never mistaken for a reference. An index selects an instance
# of the same declared resource.
REFERENCE = re.compile(
    r"\$\{\s*([a-z][a-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_-]*)"
    r"(?:\[[^\[\]]*\])?(?:\.[A-Za-z_][A-Za-z0-9_]*)?\s*\}"
)
INTERPOLATED = "\x00"
# A value that is one local and nothing else. An index or an attribute after
# the name selects a part of the local, which is not the local.
LOCAL = re.compile(r"\$\{\s*local\.([A-Za-z_][A-Za-z0-9_-]*)\s*\}")
VARIABLE = re.compile(r"\$\{\s*var\.([A-Za-z_][A-Za-z0-9_-]*)\s*\}")
# The data sources that look up one role or one policy, each with the
# arguments that name it, in the order they are tried.
ROLE_DATA = "aws_iam_role"
POLICY_DATA = "aws_iam_policy"
DATA_ARGUMENTS = {ROLE_DATA: ("name",), POLICY_DATA: ("arn", "name")}
# An attribute of such a data source that identifies what it found.
DATA_IDENTITY = re.compile(
    r"\$\{\s*data\.([a-z][a-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_-]*)"
    r"(?:\[[^\[\]]*\])?\.(?:arn|id|name)\s*\}"
)
AMBIGUOUS = object()
COLLECTION_NAME = re.compile(
    r"\$\{\s*" + COLLECTION + r"\.([A-Za-z_][A-Za-z0-9_-]*)(?:\[[^\[\]]*\])?\.name\s*\}"
)


def _resolve_ref(ref_value: Any, resource_map: Dict[str, str]) -> str:
    """Node ID of the declared resource that a value refers to.

    Only a value that is exactly one reference resolves. An expression that
    merely mentions a resource, such as a conditional, can evaluate to
    something else.
    """
    if not isinstance(ref_value, str):
        return ""
    reference = REFERENCE.fullmatch(ref_value.strip())
    if reference is None:
        return ""
    return resource_map.get(f"{reference.group(1)}.{reference.group(2)}", "")


def literal_name(value: Any, arn_pattern: re.Pattern) -> str:
    """The role or policy name that a value states literally, or "".

    An ARN often interpolates the account or partition, which leaves the name
    literal. Any other interpolated value is unknown until Terraform runs.
    """
    if not isinstance(value, str) or INTERPOLATED in value:
        return ""
    text = without_expressions(value.strip(), INTERPOLATED)
    arn = arn_pattern.search(text)
    if arn:
        name = arn.group(1).rsplit("/", 1)[-1]
    elif INTERPOLATED in text:
        return ""
    else:
        name = text.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    if INTERPOLATED in name or "{" in name or "}" in name:
        return ""
    return name


def _declare(known: Dict[Any, Any], key: Any, value: Any) -> None:
    """Record a named value. A name with two different values has neither."""
    known[key] = value if known.get(key, value) == value else AMBIGUOUS


def named_values(parsed: list[tuple[str, dict]]) -> Callable[..., Any]:
    """What a reference to a local or to an IAM data source stands for.

    The files of one directory can state the value of such a reference:
    a local whose value is one reference or a literal, and a data source
    that names its role or policy. The returned function replaces a
    reference of that kind with the stated value, through any number of
    locals, and returns every other value as it is. What Terraform has to
    evaluate, such as a variable, a function call or a part of a local,
    is left for the caller to report as unresolved.
    """
    local_values: Dict[str, Any] = {}
    data_sources: Dict[tuple[str, str], Any] = {}
    for _, content in parsed:
        for block in _as_list(content.get("locals")):
            for name, value in (block if isinstance(block, dict) else {}).items():
                _declare(local_values, name, value)
        for entry in _as_list(content.get("data")):
            for kind in DATA_ARGUMENTS:
                found = entry.get(kind) if isinstance(entry, dict) else None
                for name, body in (found or {}).items():
                    _declare(data_sources, (kind, name), body)

    def follow(value: Any, kind: str = "") -> Any:
        """The value in place of a local, or of a data source of the kind."""
        written = value
        looked_up = False
        seen: set[tuple[str, str]] = set()
        # A loop and not a recursion: the length of a chain of locals is up
        # to whoever wrote the files.
        while isinstance(value, str):
            local = LOCAL.fullmatch(value)
            data = DATA_IDENTITY.fullmatch(value)
            if local:
                key = ("local", local.group(1))
                target = local_values.get(local.group(1))
            elif data and data.group(1) == kind:
                key = (kind, data.group(2))
                body = data_sources.get(key)
                given = [
                    argument
                    for argument in DATA_ARGUMENTS[kind]
                    if isinstance(body, dict) and body.get(argument) is not None
                ]
                target = body[given[0]] if given else None
                looked_up = True
            else:
                break
            if key in seen or not isinstance(target, str):
                # A cycle, a name that is not declared or is declared twice,
                # or a value that is not one string: nothing is stated.
                return written
            seen.add(key)
            value = target
        if looked_up and kind == POLICY_DATA:
            # A lookup by name finds the AWS managed policy of that name, so
            # its flags apply as if its ARN had been written. Only a bare
            # name can complete this ARN to one that carries a flag.
            managed = f"arn:aws:iam::aws:policy/{value}"
            return managed if managed_policy_privileges(managed) else value
        return value

    return follow


def stated_values(parsed: list[tuple[str, dict]]) -> Callable[[Any], list]:
    """What a value can be known to stand for, through locals and defaults.

    The returned function lists every value that a local or a list holds, and
    every other value as it is. The default of a variable is listed beside
    the reference to it, because another value can be given in its place: the
    default can show that a value is wide, and never that it is narrow.
    """
    known: Dict[str, Dict[str, Any]] = {"local": {}, "var": {}}
    for _, content in parsed:
        for block in _as_list(content.get("locals")):
            for name, value in (block if isinstance(block, dict) else {}).items():
                _declare(known["local"], name, value)
        for block in _as_list(content.get("variable")):
            for name, body in (block if isinstance(block, dict) else {}).items():
                default = body.get("default") if isinstance(body, dict) else None
                _declare(known["var"], name, default)

    def stated(value: Any) -> list:
        found: list = []
        seen: set[str] = set()
        pending = [value]
        while pending:
            item = pending.pop()
            if isinstance(item, list):
                pending.extend(item)
                continue
            local = LOCAL.fullmatch(item) if isinstance(item, str) else None
            variable = VARIABLE.fullmatch(item) if isinstance(item, str) else None
            named = local or variable
            if named is None:
                found.append(item)
                continue
            if item in seen:
                continue
            seen.add(item)
            target = known["local" if local else "var"].get(named.group(1))
            stands = isinstance(target, (str, list))
            if stands:
                pending.append(target)
            if variable or not stands:
                found.append(item)
        # Locals that name each other state nothing.
        return found or ([value] if seen else [])

    return stated


def _resolve_role_node_id(
    role_ref: Any, resource_map: Dict[str, str], nodes_by_id: Dict[str, Node]
) -> str:
    """Node ID of a declared role or of a role that is named literally."""
    resolved = _resolve_ref(role_ref, resource_map)
    if resolved.startswith("identity:iam_role:"):
        return resolved

    role_name = literal_name(role_ref, ROLE_ARN_PATTERN)
    if not role_name:
        return ""
    role_node_id = f"identity:iam_role:{role_name}"
    _add_node(nodes_by_id, role_node_id, NodeType.IDENTITY, role_name)
    return role_node_id


def _resolve_policy_node_id(
    policy_ref: Any, resource_map: Dict[str, str], nodes_by_id: Dict[str, Node]
) -> str:
    """Node ID of a declared policy or of a policy that is named literally."""
    resolved = _resolve_ref(policy_ref, resource_map)
    if resolved.startswith("boundary:iam_policy:"):
        return resolved

    policy_name = literal_name(policy_ref, POLICY_ARN_PATTERN)
    if not policy_name:
        return ""
    policy_node_id = (
        f"boundary:iam_policy:{literal_policy_name(policy_ref, policy_name)}"
    )
    _add_node(
        nodes_by_id,
        policy_node_id,
        NodeType.BOUNDARY,
        policy_name,
        named_policy_metadata(policy_ref),
    )
    return policy_node_id


def _role_name(resource: Dict[str, Any]) -> Dict[str, Any]:
    """Node metadata for the name of a role in AWS, where it is written out.

    The node of a role is named by its resource. Anything outside Terraform
    that names the role, such as an annotation of a Kubernetes service
    account, knows it by this name.
    """
    name = resource.get("name")
    if isinstance(name, str) and name and "${" not in name:
        return {"role_name": name}
    return {}


def _permissions_boundary(resource: Dict[str, Any]) -> Dict[str, Any]:
    """Node metadata for the permissions boundary of a role, as written.

    A boundary limits what the policies of the role can allow and grants
    nothing, so it is recorded and not modeled as a relationship. Removing or
    replacing it is then a change to the role.
    """
    boundary = resource.get("permissions_boundary")
    return {} if boundary is None else {"permissions_boundary": plain(boundary)}


def _load_hcl(source: str) -> Dict[str, Any]:
    """The blocks of a source text, with its template escapes as written.

    The parser undoes $${ and %%{ in some places and leaves them in others,
    and which ones depends on its version. An escape that is undone reads like
    a reference, so a character that the source does not hold stands for the
    two signs of each while it is parsed.
    """
    escapes = [sign for sign in "$%" if f"{sign * 2}{{" in source]
    if not escapes:
        return hcl2.loads(source, serialization_options=HCL_OPTIONS)
    unused = (char for char in map(chr, PRIVATE_USE) if char not in source)
    stand_ins = {}
    for sign in escapes:
        stand_in = next(unused, None)
        if stand_in is None:
            raise ValueError("no character is left to stand for an escape")
        stand_ins[ord(stand_in)] = sign * 2
        source = source.replace(f"{sign * 2}{{", f"{stand_in}{{")

    def restored(value: Any) -> Any:
        if isinstance(value, str):
            return value.translate(stand_ins)
        if isinstance(value, list):
            return [restored(item) for item in value]
        if isinstance(value, dict):
            return {restored(key): restored(item) for key, item in value.items()}
        return value

    return restored(hcl2.loads(source, serialization_options=HCL_OPTIONS))


def _parse_hcl_object(expression: str) -> Any:
    try:
        return _load_hcl(f"value = {expression}\n").get("value")
    except Exception:
        return None


LOAD_BALANCER_TYPES = ("aws_lb", "aws_alb")
# The endings of configuration files. A .tofu file is read as a .tf file, and
# the two JSON endings are the same configuration in the JSON syntax.
JSON_ENDINGS = (".tf.json", ".tofu.json")
SOURCE_ENDINGS = (".tf", ".tofu", *JSON_ENDINGS)
# OpenTofu loads a file of the first ending in place of the file of the same
# name with the second.
REPLACED_ENDINGS = ((".tofu", ".tf"), (".tofu.json", ".tf.json"))


def load_balancer_scheme(internal: Any, kind: Any) -> str:
    """Classify a load balancer from its internal flag and type."""
    # A Gateway Load Balancer has no scheme and is never internet-facing.
    if kind == "gateway" or internal is True:
        return "internal"
    return "internet-facing" if internal is False else "unknown"


def load_balancer_edge(
    node_id: str,
    scheme: str,
    evidence: List[Evidence],
    nodes_by_id: Dict[str, Node],
) -> Edge:
    """Relate a load balancer to what reaches it.

    An internal balancer is reached from the network around it and any other
    from the public internet. An unresolved scheme is reported as unknown
    exposure instead of being assumed internal, so a policy can refuse it.
    """
    description, source, state = {
        "internal": ("Load balancer is internal", "private", ExposureState.PRIVATE),
        "internet-facing": (
            "Load balancer is internet-facing",
            "public",
            ExposureState.PUBLIC,
        ),
    }.get(
        scheme, ("Load balancer scheme is unresolved", "public", ExposureState.UNKNOWN)
    )
    _add_node(nodes_by_id, f"endpoint:{source}", NodeType.ENDPOINT, source)
    return Edge(
        from_node=f"endpoint:{source}",
        to_node=node_id,
        type=EdgeType.CROSSES_BOUNDARY,
        evidence=evidence,
        reason=description,
        exposure=Exposure(state, f"Terraform load balancer scheme {scheme}"),
    )


UNRESOLVED_GROUP_PREFIX = "boundary:unresolved_security_group:"
# What a rule names besides address ranges.
PEER_ARGUMENTS = frozenset(
    {
        "destination_security_group_id",
        "peer_security_groups",
        "prefix_list_ids",
        "referenced_security_group_id",
        "self",
        "source_security_group_id",
    }
)
RULE_RESOURCES = {
    "aws_vpc_security_group_egress_rule": "egress",
    "aws_vpc_security_group_ingress_rule": "ingress",
}


def security_group_edges(
    sg_rules: list[dict[str, Any]],
    nodes_by_id: dict[str, Node],
    resolve_sg_node: Callable[[Any], str],
    gaps: list[CoverageGap],
    values: Values | None = None,
    content_of: Callable[[str, str], str] = lambda file, address: "",
) -> list[Edge]:
    """The relationships of security group rules.

    values works out what the source writes behind a name. A plan holds the
    values themselves, and reports a peer that is not modeled on its own.
    """
    edges: list[Edge] = []
    named_ranges = 0

    def evidence_for(rule: Dict[str, Any]) -> List[Evidence]:
        return [Evidence(file=rule["file"], resource_name=rule["resource_name"])]

    def record_gap(rule: dict[str, Any], code: str, message: str) -> None:
        gaps.append(
            CoverageGap(
                code,
                rule["file"],
                rule["resource_name"],
                message,
                content_of(rule["file"], rule.get("address", "")),
            )
        )

    for rule in sg_rules:
        direction = str(rule.get("type", "")).lower()
        if direction not in {"ingress", "egress"}:
            record_gap(
                rule,
                "terraform.security_group_direction_unresolved",
                "Rule direction is unresolved",
            )
            continue

        ranges = rule_ranges(rule, values)
        sg_node_id = rule.get("security_group_node_id") or resolve_sg_node(
            rule.get("security_group_id")
        )
        # What the rule lets through, as far as each value of it is certain. A
        # rule of a group that is not known is not the same rule for having
        # the same name.
        comparable = bool(sg_node_id) and ranges.known
        if not sg_node_id:
            record_gap(
                rule,
                "terraform.security_group_target_unresolved",
                "Rule target security group is absent or unresolved",
            )
            if direction != "ingress" or not ranges.is_public:
                continue
            # Who is let in is known, whatever the group is. Nothing else of
            # the rule is related, because it says nothing without the group.
            label = rule.get("label", rule["resource_name"])
            sg_node_id = f"{UNRESOLVED_GROUP_PREFIX}{label}"
            _add_node(nodes_by_id, sg_node_id, NodeType.BOUNDARY, label)
            rule = {
                key: value for key, value in rule.items() if key not in PEER_ARGUMENTS
            }
            ranges = replace(ranges, others=(), known=True)

        peer_refs = []
        peer_refs.extend(_as_list(rule.get("peer_security_groups")))
        peer_refs.extend(_as_list(rule.get("source_security_group_id")))
        peer_refs.extend(_as_list(rule.get("destination_security_group_id")))
        peer_refs.extend(_as_list(rule.get("referenced_security_group_id")))

        peer_nodes = []
        for peer_ref in peer_refs:
            peer_node = resolve_sg_node(peer_ref)
            if peer_node:
                peer_nodes.append(peer_node)
            else:
                record_gap(
                    rule,
                    "terraform.security_group_peer_unresolved",
                    "A peer security group is absent or unresolved",
                )

        if not ranges.known:
            record_gap(
                rule,
                "terraform.security_group_cidr_unmodeled",
                "A CIDR block of a rule is not known from the scanned input",
            )
        if not ranges.named and not peer_refs:
            record_gap(
                rule,
                "terraform.security_group_peer_unmodeled",
                "Rule has no modeled CIDR or security-group reference",
            )
        elif values and any(
            values.of(rule.get(peer))[0] not in (None, False, [])
            for peer in ("self", "prefix_list_ids")
        ):
            record_gap(
                rule,
                "terraform.security_group_peer_unmodeled",
                "Self references and prefix lists of a rule are not modeled",
            )
        opened = [rule.get(part) for part in ("from_port", "to_port", "protocol")]
        if values:
            read = [values.of(part) for part in opened]
            found = [value for value, _ in read]
            comparable = comparable and all(certain for _, certain in read)
            if UNKNOWN in found:
                record_gap(
                    rule,
                    "terraform.security_group_ports_unresolved",
                    "Ports or protocol of a rule are not known from source",
                )
            opened = [
                written if value is UNKNOWN else value
                for written, value in zip(opened, found)
            ]
        ports, protocol = f"{opened[0]}-{opened[1]}", opened[2]
        opens = rule_ports(*opened) if comparable else ()

        def traffic(admitted: tuple = (), opens: tuple = opens) -> Traffic | None:
            return Traffic(opens, tuple(map(str, admitted))) if opens else None

        public_cidrs = ", ".join(ranges.public)
        named_ranges += len(ranges.others)
        if named_ranges > limits.MAX_RELATIONSHIPS:
            raise limits.TooManyRelationships(
                {"file": rule["file"], "name": rule["resource_name"]},
                "security group rule",
                limits.MAX_RELATIONSHIPS,
            )
        for network in ranges.others:
            range_node = f"endpoint:cidr:{network}"
            _add_node(nodes_by_id, range_node, NodeType.ENDPOINT, str(network))
            ends = (
                (range_node, sg_node_id)
                if direction == "ingress"
                else (sg_node_id, range_node)
            )
            edges.append(
                Edge(
                    from_node=ends[0],
                    to_node=ends[1],
                    type=EdgeType.CROSSES_BOUNDARY,
                    evidence=evidence_for(rule),
                    reason=f"{direction.capitalize()} rule ports {ports} protocol {protocol}",
                    exposure=(
                        Exposure(
                            range_state(network), f"Terraform ingress range {network}"
                        )
                        if direction == "ingress"
                        else None
                    ),
                    network_rule=NetworkRule(direction),
                    traffic=traffic((network,)),
                )
            )
        if direction == "ingress":
            for source_node in peer_nodes:
                edges.append(
                    Edge(
                        from_node=source_node,
                        to_node=sg_node_id,
                        type=EdgeType.CROSSES_BOUNDARY,
                        evidence=evidence_for(rule),
                        reason=f"Ingress rule ports {ports} protocol {protocol}",
                        network_rule=NetworkRule.INGRESS,
                        traffic=traffic(),
                    )
                )
            if public_cidrs:
                public_node_id = "endpoint:public"
                _add_node(nodes_by_id, public_node_id, NodeType.ENDPOINT, "public")
                edges.append(
                    Edge(
                        from_node=public_node_id,
                        to_node=sg_node_id,
                        type=EdgeType.CROSSES_BOUNDARY,
                        evidence=evidence_for(rule),
                        reason=f"Ingress rule open to public internet ({public_cidrs}) ports {ports} protocol {protocol}",
                        exposure=Exposure(
                            ExposureState.PUBLIC, "Terraform ingress world CIDR"
                        ),
                        network_rule=NetworkRule.INGRESS,
                        traffic=traffic(ranges.public),
                    )
                )
        else:
            for destination_node in peer_nodes:
                edges.append(
                    Edge(
                        from_node=sg_node_id,
                        to_node=destination_node,
                        type=EdgeType.CROSSES_BOUNDARY,
                        evidence=evidence_for(rule),
                        reason=f"Egress rule ports {ports} protocol {protocol}",
                        network_rule=NetworkRule.EGRESS,
                        traffic=traffic(),
                    )
                )
            if public_cidrs:
                public_node_id = "endpoint:public"
                _add_node(nodes_by_id, public_node_id, NodeType.ENDPOINT, "public")
                edges.append(
                    Edge(
                        from_node=sg_node_id,
                        to_node=public_node_id,
                        type=EdgeType.CROSSES_BOUNDARY,
                        evidence=evidence_for(rule),
                        reason=f"Egress rule open to public internet ({public_cidrs}) ports {ports} protocol {protocol}",
                        network_rule=NetworkRule.EGRESS,
                        traffic=traffic(ranges.public),
                    )
                )
    return edges


def declared_datastore(
    resource_type: str,
    label: str,
    resource: Dict[str, Any],
    scope: str,
    follow: Callable[..., Any],
    related: Mapping[tuple[str, str], Any],
) -> Declared:
    """A bucket or table that a directory declares.

    related holds the names of the keyspaces and databases of the directory.
    """

    def stated(argument: str) -> Any:
        value = follow(resource.get(argument))
        return container_name(value, related) or value

    return Declared(
        f"datastore:{resource_type}:{scoped(scope, label)}",
        resource_type,
        GRANTED_TYPES[resource_type].stated(stated),
        label,
    )


def buckets_by_name(modules: Dict[str, list[tuple[str, dict]]]) -> Dict[str, list[str]]:
    """The nodes of the declared buckets of a scan, by the name they carry.

    A resource of another shape is left to the reading of its directory,
    which reports it.
    """
    found: Dict[str, list[str]] = {}
    for scope, parsed in sorted(modules.items()):
        follow = named_values(parsed)
        for _, content in parsed:
            for entry in _as_list(content.get("resource")):
                buckets = entry.get(BUCKET) if isinstance(entry, dict) else None
                for label, resource in (
                    buckets.items() if isinstance(buckets, dict) else ()
                ):
                    if not isinstance(resource, dict):
                        continue
                    item = declared_datastore(
                        BUCKET, label, resource, scope, follow, {}
                    )
                    if item.name:
                        found.setdefault(item.name, []).append(item.node_id)
    return found


def looked_up_names(
    parsed: list[tuple[str, dict]], follow: Callable[..., Any]
) -> Dict[tuple[str, str], Any]:
    """The name that each data source of a bucket or a table states."""
    found: Dict[tuple[str, str], Any] = {}
    for _, content in parsed:
        for entry in _as_list(content.get("data")):
            for resource_type in LOOKED_UP_TYPES:
                kind = GRANTED_TYPES[resource_type]
                sources = entry.get(resource_type) if isinstance(entry, dict) else None
                for label, body in (
                    sources.items() if isinstance(sources, dict) else ()
                ):
                    name = (
                        follow(body.get(kind.name_argument))
                        if isinstance(body, dict)
                        else None
                    )
                    _declare(found, (resource_type, label), name)
    return found


def related_arguments(
    parsed: list[tuple[str, dict]], follow: Callable[..., Any]
) -> Dict[tuple[str, str], Any]:
    """What the resources state that a datastore is in, or that are in one."""
    found: Dict[tuple[str, str], Any] = {}
    for _, content in parsed:
        for entry in _as_list(content.get("resource")):
            for resource_type, argument in RELATED_ARGUMENTS.items():
                items = entry.get(resource_type) if isinstance(entry, dict) else None
                for label, body in items.items() if isinstance(items, dict) else ():
                    if isinstance(body, dict):
                        named = follow(body.get(argument))
                        _declare(found, (resource_type, label), named)
    return found


def _provider(body: Any) -> str:
    """The provider of a resource or data source, "aws" for the default one."""
    written = body.get("provider") if isinstance(body, dict) else None
    return str(written or "aws").strip("${} ")


def scoped(scope: str, name: str) -> str:
    # The scan root keeps bare names, so scanning one stack directly and
    # moving a resource between files of a directory leave IDs unchanged.
    return f"{scope}/{name}" if scope else name


def _parse_module(
    parsed: list[tuple[str, dict]],
    scope: str,
    reserved: frozenset[str] = frozenset(),
    elsewhere: Dict[str, list[str]] | None = None,
    access: ResourceAccess | None = None,
    values: Values | None = None,
    instances: Instances | None = None,
    content_of: Callable[[str, str], str] = lambda file, address: "",
    read_json: Callable[[str], Any] = lambda path: None,
) -> tuple[
    list[Node],
    list[Edge],
    list[CoverageGap],
    list[tuple[str, str, str]],
    int,
    list[Declared],
]:
    """Read the files of one directory, the unit Terraform evaluates.

    References resolve within the directory only. Returns its nodes, edges,
    coverage gaps, one (node ID, file, address) record per declaration, the
    number of resources whose type is not evaluated, and the buckets and
    tables that it declares. reserved holds node IDs that a bucket or table
    which a statement names without declaring it must not be given. elsewhere
    holds the nodes of the buckets of the whole scan, by the name they carry.
    access takes the policies, ACLs and blocks of buckets and tables, which
    are evaluated once every directory is read. values works out the ports of
    a rule, and instances says which resources may not be there. content_of
    gives the digest of a resource by its file and address, for the gaps.
    read_json gives the JSON of a file of the scan by its path.
    """
    access = access or ResourceAccess()
    unmodeled: set[tuple[str, str]] = set()
    nodes_by_id: Dict[str, Node] = {}
    edges: List[Edge] = []
    gaps: list[CoverageGap] = []
    declarations: list[tuple[str, str, str]] = []

    def qualified(name: str) -> str:
        return scoped(scope, name)

    # Map "resource_type.resource_name" -> Node ID
    resource_map: Dict[str, str] = {}
    follow = named_values(parsed)
    stated_by_input = stated_values(parsed)
    related = related_arguments(parsed, follow)

    # Secondary processing structures
    sg_rules: List[Dict[str, Any]] = []
    # What can be in a security group: its node, its type, its file, and its
    # body.
    grouped: List[tuple[str, str, str, Dict[str, Any]]] = []
    datastores: List[Dict[str, Any]] = []
    domain_policies: List[Dict[str, Any]] = []
    proxy_targets: List[Dict[str, Any]] = []
    collection_names: Dict[str, Any] = {}

    def stated(reference: str) -> Any:
        """What a reference stands for in the name of a collection."""
        match = COLLECTION_NAME.fullmatch(reference)
        return (
            collection_names.get(match.group(1), reference)
            if match
            else follow(reference)
        )

    collection_policies = Policies(lambda text: written_out(text, stated))
    workload_role_refs: List[Dict[str, Any]] = []
    iam_role_policy_attachments: List[Dict[str, Any]] = []
    iam_inline_policies: List[Dict[str, Any]] = []
    iam_roles: List[Dict[str, Any]] = []
    # The name argument of each managed policy, and its node ID.
    policy_names: list[tuple[Any, str]] = []
    # Node ID of each instance profile -> its role, and the name of each.
    profile_roles: Dict[str, Any] = {}
    profile_names: list[tuple[Any, str]] = []
    # The buckets and tables of the directory, which IAM alone reaches.
    granted: List[Declared] = []
    # The resources that say who reaches one of them, and the node of each by
    # its type and its name argument as it is written.
    access_resources: List[tuple[str, str, str, Dict[str, Any]]] = []
    written_names: Dict[tuple[str, str], list[str]] = {}
    # Node ID of each policy whose document can name one -> the resource
    # that declares it, as (file, resource name).
    grant_documents: Dict[str, tuple[str, str]] = {}
    # Node ID of each AWS managed policy that is attached and known -> what
    # it allows, and the first resource that attaches it.
    managed_grants: Dict[str, tuple[list, tuple[str, str]]] = {}

    # Policy documents are collected first because a resource can reference
    # a data source that is declared in another file of the directory.
    policy_sources = PolicySources(
        _parse_hcl_object,
        lambda name: read_json(posixpath.normpath(posixpath.join(scope, name))),
    )
    data_bodies: Dict[str, Any] = {}
    for file_path, content in parsed:
        for data_entry in _as_list(content.get("data")):
            documents = (
                data_entry.get("aws_iam_policy_document")
                if isinstance(data_entry, dict)
                else None
            )
            for name, body in (documents or {}).items():
                # Two declarations can share the name. A reference to it cannot
                # then be attributed to either.
                _declare(data_bodies, name, body)

    def listed(value: Any) -> list | None:
        """The elements of an argument, or None where they are not known."""
        if isinstance(value, str) and values:
            value, certain = values.of(value)
            value = value if certain else None
        return [follow(item) for item in value] if isinstance(value, list) else None

    read_data_documents(data_bodies, policy_sources, listed)

    # The roles are listed first as well, for the trust policies that name one
    # that is declared further on.
    role_ids = {
        f"aws_iam_role.{name}": f"identity:iam_role:{qualified(name)}"
        for _, content in parsed
        for entry in _as_list(content.get("resource"))
        if isinstance(entry, dict)
        for name in entry.get("aws_iam_role") or {}
    }

    def declared_role(value: Any) -> str:
        """The node of the role that a principal refers to, or ""."""
        return _resolve_ref(follow(value), role_ids)

    def policy_node_metadata(
        value: Any, file_path: str, resource_name: str, resource_type: str
    ) -> Dict[str, Any]:
        metadata, evaluated = policy_metadata(
            value,
            policy_sources,
            stated_by_input,
            lambda principal: bool(declared_role(principal)),
        )
        if not evaluated:
            gaps.append(
                CoverageGap(
                    "terraform.iam_policy_unresolved",
                    str(file_path),
                    resource_name,
                    "IAM policy document cannot be evaluated from source",
                    content_of(file_path, f"{resource_type}.{resource_name}"),
                )
            )
        return metadata

    for file_path, content in parsed:
        if content.get("module"):
            gaps.append(
                CoverageGap(
                    "terraform.module_unresolved",
                    file_path,
                    "module",
                    "Child module relationships are outside source-mode analysis",
                    content_of(file_path, "module"),
                )
            )
        try:
            resource_block = content.get("resource", [])
            if not isinstance(resource_block, list):
                resource_block = [resource_block] if resource_block else []

            for resource_entry in resource_block:
                for resource_type, resources in resource_entry.items():
                    for resource_name, resource in resources.items():
                        if not isinstance(resource, dict):
                            raise ValueError("expected a resource body mapping")
                        address = f"{resource_type}.{resource_name}"
                        if resource_type not in SOURCE_TYPES:
                            unmodeled.add((file_path, address))
                            message = unevaluated(
                                resource_type, writes_policy(resource_type, resource)
                            )
                            if message:
                                gaps.append(
                                    CoverageGap(
                                        "terraform.resource_type_unmodeled",
                                        file_path,
                                        f"{resource_type}.{resource_name}",
                                        message,
                                        content_of(file_path, address),
                                    )
                                )
                        if resource_type in BASES and is_open(
                            resource_type, resource, values
                        ):
                            edges.append(
                                open_edge(
                                    resource_type,
                                    qualified(resource_name),
                                    resource_name,
                                    [Evidence(file_path, resource_name=resource_name)],
                                    nodes_by_id,
                                )
                            )
                        if resource_type in ("aws_security_group", DEFAULT_GROUP_TYPE):
                            generated = resource.get("dynamic") or any(
                                not isinstance(rule, dict)
                                for direction in ("ingress", "egress")
                                for rule in _as_list(resource.get(direction))
                            )
                            if generated:
                                gaps.append(
                                    CoverageGap(
                                        "terraform.security_group_dynamic_rule",
                                        file_path,
                                        f"{resource_type}.{resource_name}",
                                        "Rules of a security group that a dynamic block or an expression gives cannot be read from source",
                                        content_of(file_path, address),
                                    )
                                )
                            prefix = (
                                DEFAULT_GROUP_PREFIX
                                if resource_type == DEFAULT_GROUP_TYPE
                                else "boundary:"
                            )
                            node_id = f"{prefix}{qualified(resource_name)}"
                            _add_node(
                                nodes_by_id, node_id, NodeType.BOUNDARY, resource_name
                            )
                            resource_map[f"{resource_type}.{resource_name}"] = node_id

                            for direction in ("ingress", "egress"):
                                for rule in _as_list(resource.get(direction)):
                                    if not isinstance(rule, dict):
                                        continue
                                    sg_rules.append(
                                        {
                                            "type": direction,
                                            "security_group_node_id": node_id,
                                            "peer_security_groups": rule.get(
                                                "security_groups"
                                            ),
                                            "source_security_group_id": rule.get(
                                                "source_security_group_id"
                                            ),
                                            "destination_security_group_id": rule.get(
                                                "destination_security_group_id"
                                            ),
                                            "referenced_security_group_id": rule.get(
                                                "referenced_security_group_id"
                                            ),
                                            "cidr_blocks": rule.get("cidr_blocks"),
                                            "ipv6_cidr_blocks": rule.get(
                                                "ipv6_cidr_blocks"
                                            ),
                                            "self": rule.get("self"),
                                            "prefix_list_ids": rule.get(
                                                "prefix_list_ids"
                                            ),
                                            "protocol": rule.get("protocol"),
                                            "from_port": rule.get("from_port"),
                                            "to_port": rule.get("to_port"),
                                            "file": str(file_path),
                                            "resource_name": resource_name,
                                            "address": address,
                                        }
                                    )

                        elif resource_type == "aws_security_group_rule":
                            sg_rules.append(
                                {
                                    "type": resource.get("type"),
                                    "security_group_id": resource.get(
                                        "security_group_id"
                                    ),
                                    "source_security_group_id": resource.get(
                                        "source_security_group_id"
                                    ),
                                    "destination_security_group_id": resource.get(
                                        "destination_security_group_id"
                                    ),
                                    "referenced_security_group_id": resource.get(
                                        "referenced_security_group_id"
                                    ),
                                    "peer_security_groups": resource.get(
                                        "security_groups"
                                    ),
                                    "cidr_blocks": resource.get("cidr_blocks"),
                                    "ipv6_cidr_blocks": resource.get(
                                        "ipv6_cidr_blocks"
                                    ),
                                    "self": resource.get("self"),
                                    "prefix_list_ids": resource.get("prefix_list_ids"),
                                    "protocol": resource.get("protocol"),
                                    "from_port": resource.get("from_port"),
                                    "to_port": resource.get("to_port"),
                                    "file": str(file_path),
                                    "resource_name": resource_name,
                                    "address": address,
                                    "label": qualified(address),
                                }
                            )

                        elif resource_type in RULE_RESOURCES:
                            # A rule names one peer. One that names a prefix
                            # list has none of these.
                            sg_rules.append(
                                {
                                    "type": RULE_RESOURCES[resource_type],
                                    "security_group_id": resource.get(
                                        "security_group_id"
                                    ),
                                    "referenced_security_group_id": resource.get(
                                        "referenced_security_group_id"
                                    ),
                                    "cidr_blocks": resource.get("cidr_ipv4"),
                                    "ipv6_cidr_blocks": resource.get("cidr_ipv6"),
                                    "protocol": resource.get("ip_protocol"),
                                    "from_port": resource.get("from_port"),
                                    "to_port": resource.get("to_port"),
                                    "file": str(file_path),
                                    "resource_name": resource_name,
                                    "address": address,
                                    "label": qualified(address),
                                }
                            )

                        elif resource_type in LOAD_BALANCER_TYPES:
                            node_id = (
                                f"endpoint:{resource_type}:{qualified(resource_name)}"
                            )
                            # The provider default for an unset internal
                            # argument is an internet-facing load balancer.
                            scheme = load_balancer_scheme(
                                resource.get("internal", False),
                                resource.get("load_balancer_type"),
                            )
                            _add_node(
                                nodes_by_id,
                                node_id,
                                NodeType.ENDPOINT,
                                resource_name,
                                {"declared_scheme": scheme},
                            )
                            resource_map[f"{resource_type}.{resource_name}"] = node_id
                            if scheme == "unknown":
                                gaps.append(
                                    CoverageGap(
                                        "terraform.load_balancer_scheme_unresolved",
                                        str(file_path),
                                        resource_name,
                                        "Load balancer internal argument is not a literal boolean",
                                        content_of(file_path, address),
                                    )
                                )
                            edges.append(
                                load_balancer_edge(
                                    node_id,
                                    scheme,
                                    [
                                        Evidence(
                                            file=str(file_path),
                                            resource_name=resource_name,
                                        )
                                    ],
                                    nodes_by_id,
                                )
                            )

                        elif resource_type in DATASTORE_TYPES:
                            node_id = (
                                f"datastore:{resource_type}:{qualified(resource_name)}"
                            )
                            _add_node(
                                nodes_by_id, node_id, NodeType.DATASTORE, resource_name
                            )
                            resource_map[f"{resource_type}.{resource_name}"] = node_id
                            datastores.append(
                                {
                                    "node_id": node_id,
                                    "type": resource_type,
                                    "resource": resource,
                                    "file": str(file_path),
                                    "resource_name": resource_name,
                                    "address": address,
                                }
                            )

                        elif resource_type == PROXY_TARGET:
                            proxy_targets.append(
                                {
                                    "node_id": "",
                                    "type": resource_type,
                                    "resource": resource,
                                    "file": str(file_path),
                                    "resource_name": resource_name,
                                    "address": address,
                                }
                            )

                        elif resource_type in POLICY_TYPES:
                            domain_policies.append(
                                {
                                    "type": resource_type,
                                    "resource": resource,
                                    "file": str(file_path),
                                    "resource_name": resource_name,
                                    "address": address,
                                }
                            )

                        elif resource_type in COLLECTION_TYPES:
                            owner = {
                                "file": str(file_path),
                                "resource_name": resource_name,
                                "address": address,
                            }
                            if resource_type != COLLECTION:
                                kept = resource_type == SECURITY_POLICY
                                if kept and follow(resource.get("type")) == ENCRYPTION:
                                    continue
                                value = follow(resource.get("policy"))
                                document = read_document(value, policy_sources)
                                (
                                    collection_policies.network
                                    if kept
                                    else collection_policies.access
                                ).append(
                                    Policy(
                                        owner,
                                        document,
                                        value if document is None else document,
                                        evidence=[
                                            Evidence(
                                                file=file_path,
                                                resource_name=resource_name,
                                            )
                                        ],
                                    )
                                )
                                continue
                            node_id = (
                                f"datastore:{resource_type}:{qualified(resource_name)}"
                            )
                            _add_node(
                                nodes_by_id, node_id, NodeType.DATASTORE, resource_name
                            )
                            resource_map[f"{resource_type}.{resource_name}"] = node_id
                            collection_names[resource_name] = resource.get("name")
                            collection_policies.collections.append(
                                Collection(
                                    owner,
                                    node_id,
                                    resource.get("name"),
                                    [
                                        Evidence(
                                            file=file_path, resource_name=resource_name
                                        )
                                    ],
                                )
                            )

                        elif resource_type in GRANTED_TYPES:
                            item = declared_datastore(
                                resource_type,
                                resource_name,
                                resource,
                                scope,
                                follow,
                                related,
                            )
                            _add_node(
                                nodes_by_id,
                                item.node_id,
                                NodeType.DATASTORE,
                                resource_name,
                            )
                            resource_map[f"{resource_type}.{resource_name}"] = (
                                item.node_id
                            )
                            granted.append(item)
                            named = resource.get(
                                GRANTED_TYPES[resource_type].name_argument
                            )
                            if isinstance(named, str):
                                written_names.setdefault(
                                    (resource_type, named), []
                                ).append(item.node_id)
                            if resource_type == BUCKET:
                                access_resources.append(
                                    (BUCKET, str(file_path), resource_name, resource)
                                )

                        elif resource_type in ACCESS_TYPES:
                            access_resources.append(
                                (resource_type, str(file_path), resource_name, resource)
                            )

                        elif resource_type == "aws_iam_role":
                            node_id = f"identity:iam_role:{qualified(resource_name)}"
                            _add_node(
                                nodes_by_id,
                                node_id,
                                NodeType.IDENTITY,
                                resource_name,
                                {
                                    **policy_node_metadata(
                                        resource.get("assume_role_policy"),
                                        file_path,
                                        resource_name,
                                        resource_type,
                                    ),
                                    **_permissions_boundary(resource),
                                    **_role_name(resource),
                                },
                            )
                            resource_map[f"{resource_type}.{resource_name}"] = node_id
                            iam_roles.append(
                                {
                                    "node_id": node_id,
                                    "resource": resource,
                                    "file": str(file_path),
                                    "resource_name": resource_name,
                                    "address": address,
                                }
                            )

                        elif resource_type == "aws_iam_policy":
                            own_name = own_policy_name(qualified(resource_name))
                            node_id = f"boundary:iam_policy:{own_name}"
                            _add_node(
                                nodes_by_id,
                                node_id,
                                NodeType.BOUNDARY,
                                resource_name,
                                policy_node_metadata(
                                    resource.get("policy"),
                                    file_path,
                                    resource_name,
                                    resource_type,
                                ),
                            )
                            resource_map[f"{resource_type}.{resource_name}"] = node_id
                            grant_documents.setdefault(
                                node_id, (str(file_path), resource_name)
                            )
                            policy_names.append((resource.get("name"), node_id))

                        elif resource_type == "aws_iam_instance_profile":
                            node_id = f"identity:iam_profile:{qualified(resource_name)}"
                            _add_node(
                                nodes_by_id, node_id, NodeType.IDENTITY, resource_name
                            )
                            resource_map[f"{resource_type}.{resource_name}"] = node_id
                            role_ref = resource.get("role")
                            profile_roles[node_id] = role_ref
                            profile_names.append((resource.get("name"), node_id))

                        elif resource_type == "aws_instance":
                            node_id = f"workload:ec2:{qualified(resource_name)}"
                            given = resource.get(ADDRESS_ARGUMENT)
                            if values:
                                given = values.of(given)[0]
                            _add_node(
                                nodes_by_id,
                                node_id,
                                NodeType.WORKLOAD,
                                resource_name,
                                address_metadata(given),
                            )
                            resource_map[f"{resource_type}.{resource_name}"] = node_id
                            workload_role_refs.append(
                                {
                                    "workload_node_id": node_id,
                                    "kind": "instance_profile",
                                    "ref": resource.get("iam_instance_profile"),
                                    "file": str(file_path),
                                    "resource_name": resource_name,
                                    "address": address,
                                    "reason": "EC2 instance uses IAM instance profile",
                                }
                            )

                        elif resource_type == ASSOCIATION:
                            node_id = associated_account(
                                resource.get("namespace"),
                                resource.get("service_account"),
                            )
                            if not node_id:
                                gaps.append(
                                    CoverageGap(
                                        ASSOCIATION_UNRESOLVED,
                                        str(file_path),
                                        resource_name,
                                        "The namespace and the service account of "
                                        "the association cannot be read from source",
                                        content_of(file_path, address),
                                    )
                                )
                                continue
                            _add_node(
                                nodes_by_id,
                                node_id,
                                NodeType.IDENTITY,
                                resource["service_account"],
                            )
                            workload_role_refs.extend(
                                {
                                    "workload_node_id": node_id,
                                    "kind": "role",
                                    "ref": resource.get(argument),
                                    "file": str(file_path),
                                    "resource_name": resource_name,
                                    "address": address,
                                    "reason": ASSOCIATION_REASON,
                                }
                                for argument in ("role_arn", "target_role_arn")
                            )

                        elif resource_type == ADDON:
                            given = [(ADDON_REASON, resource.get(ADDON_ROLE))] + [
                                (ASSOCIATION_REASON, block.get("role_arn"))
                                for block in _as_list(resource.get(ADDON_BLOCK))
                                if isinstance(block, dict)
                            ]
                            given = [(reason, ref) for reason, ref in given if ref]
                            generated = any(
                                isinstance(entry, dict) and ADDON_BLOCK in entry
                                for entry in _as_list(resource.get("dynamic"))
                            )
                            if generated:
                                gaps.append(
                                    CoverageGap(
                                        "terraform.workload_role_unresolved",
                                        str(file_path),
                                        resource_name,
                                        "Pod identity associations of the add-on "
                                        "are generated and cannot be read from "
                                        "source",
                                        content_of(file_path, address),
                                    )
                                )
                            if given or generated:
                                node_id = f"{ADDON_PREFIX}{qualified(resource_name)}"
                                _add_node(
                                    nodes_by_id,
                                    node_id,
                                    NodeType.WORKLOAD,
                                    resource_name,
                                )
                                resource_map[f"{resource_type}.{resource_name}"] = (
                                    node_id
                                )
                                workload_role_refs.extend(
                                    {
                                        "workload_node_id": node_id,
                                        "kind": "role",
                                        "ref": ref,
                                        "file": str(file_path),
                                        "resource_name": resource_name,
                                        "address": address,
                                        "reason": reason,
                                    }
                                    for reason, ref in given
                                )

                        elif resource_type == "aws_lambda_function":
                            node_id = f"workload:lambda:{qualified(resource_name)}"
                            _add_node(
                                nodes_by_id, node_id, NodeType.WORKLOAD, resource_name
                            )
                            resource_map[f"{resource_type}.{resource_name}"] = node_id
                            workload_role_refs.append(
                                {
                                    "workload_node_id": node_id,
                                    "kind": "role",
                                    "ref": resource.get("role"),
                                    "file": str(file_path),
                                    "resource_name": resource_name,
                                    "address": address,
                                    "reason": "Lambda function assumes IAM role",
                                }
                            )

                        elif resource_type == "aws_ecs_task_definition":
                            node_id = f"workload:ecs_task:{qualified(resource_name)}"
                            _add_node(
                                nodes_by_id, node_id, NodeType.WORKLOAD, resource_name
                            )
                            resource_map[f"{resource_type}.{resource_name}"] = node_id
                            workload_role_refs.append(
                                {
                                    "workload_node_id": node_id,
                                    "kind": "role",
                                    "ref": resource.get("task_role_arn"),
                                    "file": str(file_path),
                                    "resource_name": resource_name,
                                    "address": address,
                                    "reason": "ECS task assumes IAM task role",
                                }
                            )
                            workload_role_refs.append(
                                {
                                    "workload_node_id": node_id,
                                    "kind": "role",
                                    "ref": resource.get("execution_role_arn"),
                                    "file": str(file_path),
                                    "resource_name": resource_name,
                                    "address": address,
                                    "reason": "ECS task assumes IAM execution role",
                                }
                            )

                        elif resource_type == "aws_iam_role_policy_attachment":
                            iam_role_policy_attachments.append(
                                {
                                    "role": resource.get("role"),
                                    "policy_arn": resource.get("policy_arn"),
                                    "file": str(file_path),
                                    "resource_name": resource_name,
                                    "address": address,
                                }
                            )

                        elif resource_type == "aws_iam_role_policy":
                            iam_inline_policies.append(
                                {
                                    "role": resource.get("role"),
                                    "metadata": policy_node_metadata(
                                        resource.get("policy"),
                                        file_path,
                                        resource_name,
                                        resource_type,
                                    ),
                                    "policy_name": resource.get("name")
                                    or resource_name,
                                    "file": str(file_path),
                                    "resource_name": resource_name,
                                    "address": address,
                                }
                            )

                        declared_node = resource_map.get(
                            f"{resource_type}.{resource_name}"
                        )
                        if declared_node is not None and resource_type in GROUPS_OF:
                            grouped.append(
                                (declared_node, resource_type, file_path, resource)
                            )
                        if declared_node is not None:
                            nodes_by_id[declared_node].evidence.append(
                                Evidence(file=file_path, resource_name=resource_name)
                            )
                            declarations.append(
                                (
                                    declared_node,
                                    file_path,
                                    f"{resource_type}.{resource_name}",
                                )
                            )

        except (AttributeError, TypeError, ValueError) as exc:
            raise ValueError(f"{file_path}: invalid Terraform resource shape") from exc

    def record_gap(resource: Dict[str, Any], code: str, message: str) -> None:
        gaps.append(
            CoverageGap(
                code,
                resource["file"],
                resource["resource_name"],
                message,
                content_of(resource["file"], resource.get("address", "")),
            )
        )

    def resolve_sg_node(ref_value: Any) -> str:
        resolved = _resolve_ref(follow(ref_value), resource_map)
        if resolved.startswith("boundary:"):
            return resolved
        return ""

    edges.extend(
        security_group_edges(
            sg_rules,
            nodes_by_id,
            resolve_sg_node,
            gaps,
            values or Values([]),
            content_of,
        )
    )

    def declared(ref_value: Any, resource_type: str) -> str:
        """Node ID of the declared resource of a type that a value refers to."""
        ref_value = follow(ref_value)
        reference = (
            REFERENCE.fullmatch(ref_value.strip())
            if isinstance(ref_value, str)
            else None
        )
        if reference is None or reference.group(1) != resource_type:
            return ""
        return resource_map.get(f"{resource_type}.{reference.group(2)}", "")

    def listed_groups(written: Any) -> list:
        """The entries of an argument, or of the local that stands for it."""
        if values and isinstance(written, str) and LOCAL.fullmatch(written):
            held = values.of(written)[0]
            written = held if isinstance(held, list) else written
        return [ref for ref in _as_list(written) if ref != ""]

    members = []
    for node_id, resource_type, file_path, resource in grouped:
        block, arguments = GROUPS_OF[resource_type]
        holders = _as_list(resource.get(block)) if block else [resource]
        refs = [
            ref
            for holder in holders
            if isinstance(holder, dict)
            for argument in arguments
            for ref in listed_groups(holder.get(argument))
        ]
        found = [resolve_sg_node(ref) for ref in refs]
        resource_name = nodes_by_id[node_id].name
        if not all(found) or (block and is_generated(resource, block)):
            gaps.append(
                CoverageGap(
                    MEMBER_UNRESOLVED,
                    file_path,
                    resource_name,
                    UNRESOLVED_MESSAGE,
                    content_of(file_path, f"{resource_type}.{resource_name}"),
                )
            )
        given = resource.get(ADDRESS_ARGUMENT)
        members.append(
            Member(
                node_id,
                Evidence(file=file_path, resource_name=resource_name),
                tuple(filter(None, found)),
                resource_type == "aws_instance"
                and has_address(values.of(given)[0] if values else given),
            )
        )
    edges.extend(
        member_edges(members, edges, instances.leaves_out if instances else None)
    )

    # The policy resources of each domain. One refers to its domain, or
    # writes the name of the domain as the domain itself does.
    policies_of: Dict[str, List[Dict[str, Any]]] = {}
    for item in domain_policies:
        domain_type = POLICY_TYPES[item["type"]]
        name = follow(item["resource"].get(NAME_ARGUMENT))
        target = declared(name, domain_type)
        targets = (
            [target]
            if target
            else [
                datastore["node_id"]
                for datastore in datastores
                if datastore["type"] == domain_type
                and name is not None
                and follow(datastore["resource"].get(NAME_ARGUMENT)) == name
            ]
        )
        if not targets:
            record_gap(
                item,
                UNMATCHED,
                "The domain of this access policy is not declared in its directory",
            )
        for node_id in targets:
            policies_of.setdefault(node_id, []).append(item)

    def access_policies(datastore: Dict[str, Any]) -> list:
        """Each policy document of a domain: where it is written, and what
        it lets in or why that is not known."""
        written = [
            (item, item["resource"].get(POLICY_ARGUMENT))
            for item in policies_of.get(datastore["node_id"], [])
        ]
        if datastore["resource"].get(POLICY_ARGUMENT) is not None:
            written.insert(0, (datastore, datastore["resource"][POLICY_ARGUMENT]))
        results, hashed = [], []
        for owner, value in written:
            value = follow(value)
            document = read_policy_document(value, policy_sources)
            hashed.append(value if document is None else document)
            state, cause = admitted(document)
            results.append((owner, state, UNDECIDED, cause))
        if hashed:
            nodes_by_id[datastore["node_id"]].metadata[HASH] = policies_hash(hashed)
        return results

    for datastore in datastores:
        kind = DATASTORE_TYPES[datastore["type"]]
        resource = datastore["resource"]
        evidence = [
            Evidence(file=datastore["file"], resource_name=datastore["resource_name"])
        ]
        holders = [resource]
        # Whether the block that holds the security groups cannot be read.
        unread = False
        if kind.block and not kind.outside:
            blocks = _as_list(resource.get(kind.block))
            holders = [block for block in blocks if isinstance(block, dict)]
            unread = len(holders) < len(blocks) or is_generated(resource, kind.block)
        elif kind.block:
            policies = access_policies(datastore)
            holders = _as_list(resource.get(kind.block))
            problem = ""
            if not all(isinstance(holder, dict) for holder in holders):
                problem = f"Domain {kind.block} argument is not a block"
            elif not holders and is_generated(resource, kind.block):
                # Whether the block exists depends on what generates it.
                problem = (
                    f"Domain {kind.block} block is generated, so its endpoint "
                    "and its security groups are not known"
                )
            if problem:
                record_gap(
                    datastore, "terraform.datastore_public_access_unresolved", problem
                )
            if problem:
                edges.append(
                    public_access_edge(
                        datastore["node_id"],
                        ExposureState.UNKNOWN,
                        OUTSIDE_VPC_BASIS,
                        evidence,
                        nodes_by_id,
                        BLOCK_UNRESOLVED_BASIS,
                    )
                )
                continue
            if not holders:
                # Outside a VPC the access policy alone decides who is let in.
                login = demands_login(
                    setting_values(resource, LOGIN),
                    setting_values(resource, ANONYMOUS),
                )
                decision = decide(
                    policies, login, (datastore, UNDECIDED, LOGIN_NOT_KNOWN)
                )
                for owner, code, message in decision.gaps:
                    record_gap(owner, code, message)
                edges.append(
                    public_access_edge(
                        datastore["node_id"],
                        (
                            ExposureState.UNKNOWN
                            if decision.gaps
                            else ExposureState.PUBLIC
                        ),
                        OUTSIDE_VPC_BASIS,
                        evidence,
                        nodes_by_id,
                        decision.unresolved,
                        decision.admits,
                        decision.by_login,
                    )
                )
                continue
        state, detail = None, ""
        if kind.setting:
            state, detail = declared_setting(kind.setting, resource)
        elif kind.public:
            subnet_group = resource.get("db_subnet_group_name")
            state, detail = declared_public_access(
                datastore["type"],
                resource,
                # A reference to a subnet group resource is taken as one of the
                # stack's own, whether or not it is declared in this directory.
                isinstance(subnet_group, str)
                and (match := REFERENCE.fullmatch(subnet_group.strip())) is not None
                and match.group(1) == "aws_db_subnet_group",
            )
        refs = [ref for holder in holders for ref in _as_list(holder.get(kind.groups))]
        groups = [declared(ref, "aws_security_group") for ref in refs]
        edges.extend(
            membership_edge(group, datastore["node_id"], evidence)
            for group in dict.fromkeys(filter(None, groups))
        )
        if not all(groups) or (kind.group_names and resource.get(GROUP_NAMES_ARGUMENT)):
            # Without the group, a rule into it is not seen as a path to the
            # datastore, and that must not pass as complete.
            record_gap(
                datastore,
                "terraform.datastore_security_group_unresolved",
                "A security group of this datastore is not declared in the "
                "scanned source, so rules into it are not related to the "
                "datastore",
            )
        elif unread:
            record_gap(
                datastore,
                "terraform.datastore_security_group_unresolved",
                f"Datastore {kind.block} block is generated or is not a block, "
                "so its security groups are not known",
            )
        elif (
            not refs
            and in_default_group(kind, resource)
            and not (kind.setting and state == ExposureState.PUBLIC)
        ):
            record_gap(datastore, DEFAULT_GROUP, DEFAULT_GROUP_MESSAGE)
        if state is None:
            continue
        if state == ExposureState.UNKNOWN:
            record_gap(
                datastore, "terraform.datastore_public_access_unresolved", detail
            )
        edges.append(
            public_access_edge(
                datastore["node_id"],
                state,
                detail,
                evidence,
                nodes_by_id,
                kind.setting.unresolved if kind.setting else UNRESOLVED_BASIS,
            )
        )

    named_nodes: Dict[tuple[str, str], List[str]] = {}
    for item in datastores:
        if item["type"] in NAME_ARGUMENTS:
            stated = follow(item["resource"].get(NAME_ARGUMENTS[item["type"]]))
            if isinstance(stated, str):
                named_nodes.setdefault((item["type"], stated), []).append(
                    item["node_id"]
                )

    def behind_front(named: Named, value: Any) -> str:
        """The one datastore that a front names, by reference or by name."""
        value = follow(value)
        if node_id := declared(value, named.resource_type):
            return node_id
        found = (
            named_nodes.get((named.resource_type, value), [])
            if isinstance(value, str)
            else []
        )
        return found[0] if len(found) == 1 else ""

    edges.extend(
        front_edges(
            [
                Front(
                    item["type"],
                    item["node_id"],
                    [Evidence(file=item["file"], resource_name=item["resource_name"])],
                    item,
                    {
                        named.argument: item["resource"].get(named.argument)
                        for named in named_arguments(item["type"])
                    },
                )
                for item in (*datastores, *proxy_targets)
                if item["type"] in BEHIND_OF
            ],
            [(item["node_id"], item) for item in datastores if item["type"] == PROXY],
            behind_front,
            record_gap,
        )
    )

    # Process workload -> IAM role assumptions
    for binding in workload_role_refs:
        workload_node_id = binding["workload_node_id"]
        ref_value = binding.get("ref")
        if not ref_value:
            continue

        role_node_id = ""
        if binding.get("kind") == "instance_profile":
            profile_ref = follow(ref_value)
            profile = _resolve_ref(profile_ref, resource_map)
            if not profile and isinstance(profile_ref, str) and "${" not in profile_ref:
                # A literal is the name of a profile, never the label of one.
                named = {
                    node_id
                    for name, node_id in profile_names
                    if follow(name) == profile_ref
                }
                profile = named.pop() if len(named) == 1 else ""
            profile_role_ref = profile_roles.get(profile)
            if profile_role_ref:
                role_node_id = _resolve_role_node_id(
                    follow(profile_role_ref, ROLE_DATA), resource_map, nodes_by_id
                )
        else:
            role_node_id = _resolve_role_node_id(
                follow(ref_value, ROLE_DATA), resource_map, nodes_by_id
            )

        if not role_node_id:
            record_gap(
                binding,
                "terraform.workload_role_unresolved",
                "Workload IAM role or instance profile is unresolved",
            )
            continue

        edges.append(
            Edge(
                from_node=workload_node_id,
                to_node=role_node_id,
                type=EdgeType.ASSUMES_IDENTITY,
                evidence=[
                    Evidence(
                        file=binding["file"], resource_name=binding["resource_name"]
                    )
                ],
                reason=binding["reason"],
            )
        )

    def attach_policy(source: Dict[str, Any], policy_ref: Any, role: str = "") -> bool:
        """Relate a role to a managed policy. False when an end is unresolved.

        role is the node of the role when the role itself names the policy,
        and is otherwise read from the role argument of the attachment.
        """
        # A role or policy that is named literally becomes a node only when
        # both ends resolve, so half of an unresolved grant leaves no trace.
        named: Dict[str, Node] = {}
        role_node_id = role or _resolve_role_node_id(
            follow(source.get("role"), ROLE_DATA), resource_map, named
        )
        policy_ref = follow(policy_ref, POLICY_DATA)
        policy_node_id = _resolve_policy_node_id(policy_ref, resource_map, named)
        for end, node_id in (("role", role_node_id), ("policy", policy_node_id)):
            if not node_id:
                record_gap(
                    source,
                    "terraform.iam_attachment_unresolved",
                    f"IAM policy attachment {end} is unresolved",
                )
        if not role_node_id or not policy_node_id:
            return False
        for node_id, node in named.items():
            nodes_by_id.setdefault(node_id, node)
        allowed = managed_policy_statements(policy_ref)
        if allowed:
            managed_grants.setdefault(
                policy_node_id, (allowed, (source["file"], source["resource_name"]))
            )

        edges.append(
            Edge(
                from_node=role_node_id,
                to_node=policy_node_id,
                type=EdgeType.CROSSES_BOUNDARY,
                evidence=[
                    Evidence(file=source["file"], resource_name=source["resource_name"])
                ],
                reason="IAM role policy attachment",
            )
        )
        return True

    def add_inline_policy(
        source: Dict[str, Any],
        role_node_id: str,
        policy_node_id: str,
        policy_name: str,
        metadata: Dict[str, Any],
        address: str,
    ) -> None:
        _add_node(nodes_by_id, policy_node_id, NodeType.BOUNDARY, policy_name, metadata)
        declarations.append((policy_node_id, source["file"], address))
        grant_documents.setdefault(
            policy_node_id, (source["file"], source["resource_name"])
        )
        edges.append(
            Edge(
                from_node=role_node_id,
                to_node=policy_node_id,
                type=EdgeType.CROSSES_BOUNDARY,
                evidence=[
                    Evidence(file=source["file"], resource_name=source["resource_name"])
                ],
                reason="IAM inline role policy",
            )
        )

    # Process IAM role policy attachments
    for attachment in iam_role_policy_attachments:
        attach_policy(attachment, attachment.get("policy_arn"))

    # Process inline IAM role policies
    for inline_policy in iam_inline_policies:
        role_node_id = _resolve_role_node_id(
            follow(inline_policy.get("role"), ROLE_DATA), resource_map, nodes_by_id
        )
        if not role_node_id:
            record_gap(
                inline_policy,
                "terraform.iam_inline_role_unresolved",
                "Inline policy role is unresolved",
            )
            continue

        # The resource label identifies the node. The name argument is unique
        # per role only, so two roles can each have a policy with one name.
        label = inline_policy["resource_name"]
        add_inline_policy(
            inline_policy,
            role_node_id,
            f"boundary:iam_policy_inline:{qualified(label)}",
            inline_policy["policy_name"],
            inline_policy["metadata"],
            f"aws_iam_role_policy.{label}",
        )

    def boundary_policy(value: Any) -> str:
        """The node of the declared policy that is a permissions boundary."""
        value = follow(value, POLICY_DATA)
        node_id = _resolve_ref(value, resource_map)
        if node_id:
            return node_id if node_id.startswith("boundary:iam_policy:") else ""
        name = literal_name(value, POLICY_ARN_PATTERN)
        if not name or MANAGED_ARN.fullmatch(value.strip()):
            return ""
        named = {item for given, item in policy_names if follow(given) == name}
        return named.pop() if len(named) == 1 else ""

    # Process the policies that a role names in its own arguments. They are
    # modeled like the separate resources above, so that moving a policy
    # between the two forms changes nothing.
    for role in iam_roles:
        resource = role["resource"]
        label = role["resource_name"]
        if limit := boundary_policy(resource.get("permissions_boundary")):
            nodes_by_id[role["node_id"]].metadata["permissions_boundary_policy"] = limit
        trust = read_policy_document(resource.get("assume_role_policy"), policy_sources)
        for other in map(declared_role, assuming_principals(trust)):
            if other and other != role["node_id"]:
                edges.append(
                    Edge(
                        from_node=other,
                        to_node=role["node_id"],
                        type=EdgeType.ASSUMES_IDENTITY,
                        evidence=[Evidence(file=role["file"], resource_name=label)],
                        reason=TRUST_REASON,
                    )
                )
        # What adds no relationship because it cannot be read.
        unread: Dict[str, list] = {}

        managed = resource.get("managed_policy_arns")
        if managed is not None and not isinstance(managed, list):
            record_gap(
                role,
                "terraform.iam_attachment_unresolved",
                "IAM role managed_policy_arns cannot be read from source",
            )
            unread.setdefault("managed_policy_arns", []).append(managed)
            managed = []
        for policy_ref in managed or []:
            if not attach_policy(role, policy_ref, role["node_id"]):
                unread.setdefault("managed_policy_arns", []).append(policy_ref)

        for position, block in enumerate(_as_list(resource.get("inline_policy")), 1):
            if not isinstance(block, dict):
                raise ValueError(f"{role['file']}: invalid Terraform resource shape")
            if block.get("policy") is None:
                # An empty block declares that the role has no inline policy.
                continue
            name = block.get("name")
            literal = isinstance(name, str) and name.strip() and "${" not in name
            # A name is unique within its role. One that Terraform fills in is
            # not known, and the block is told apart by its position.
            suffix = name if literal else f"#{position}"
            add_inline_policy(
                role,
                role["node_id"],
                f"boundary:iam_policy_inline:{qualified(label)}:{suffix}",
                name if isinstance(name, str) and name else label,
                policy_node_metadata(
                    block["policy"], role["file"], label, "aws_iam_role"
                ),
                f"aws_iam_role.{label}",
            )

        generated = [
            entry["inline_policy"]
            for entry in _as_list(resource.get("dynamic"))
            if isinstance(entry, dict) and "inline_policy" in entry
        ]
        if generated:
            record_gap(
                role,
                "terraform.iam_policy_unresolved",
                "IAM inline policies of the role are generated and cannot be "
                "read from source",
            )
            unread["inline_policy"] = generated

        if unread:
            # The first declaration of a role that is declared twice is kept,
            # like the rest of its node.
            nodes_by_id[role["node_id"]].metadata.setdefault(
                "unmodeled_policies_sha256", unread_policies_hash(unread)
            )

    looked_up = looked_up_names(parsed, follow)
    datastore_of = {item.node_id: item for item in granted}

    def access_targets(kind: PolicyOf, value: Any) -> list[tuple[str, str, str]]:
        """The datastores that an argument names."""
        value = passed_on(follow(value), related)
        if not isinstance(value, str):
            return []
        text = value.strip()
        found = []
        if _resolve_ref(text, resource_map) in datastore_of:
            found = [_resolve_ref(text, resource_map)]
        elif not kind.by_arn:
            # The same expression as the name. A name is no ARN.
            for resource_type in kind.resource_types:
                found += written_names.get((resource_type, text), [])
        items = [datastore_of[node_id] for node_id in found]
        if items:
            return [
                (item.resource_type, item.node_id, item.label)
                for item in items
                if item.resource_type in kind.resource_types
            ]
        lookup = DATA_LOOKUP.fullmatch(text)
        name: Any
        if lookup and lookup.group(1) in kind.resource_types:
            resource_type = lookup.group(1)
            name = looked_up.get((resource_type, lookup.group(2)))
        else:
            resource_type, name = named_datastore(kind, text)
        if not isinstance(name, str) or not NAME.fullmatch(name):
            return []
        found = [
            item.node_id
            for item in granted
            if (item.resource_type, item.name) == (resource_type, name)
        ]
        if resource_type == BUCKET:
            found = found or (elsewhere or {}).get(name, [])
        outside = f"datastore:{resource_type}:{name}"
        if not found and (outside in datastore_of or outside in reserved):
            # The ID is that of a declared one with another name.
            return []
        return [(resource_type, node_id, name) for node_id in found or [outside]]

    def named_principal(value: Any) -> tuple[str, Node | None, str]:
        """The node of a principal that a statement names."""
        named: Dict[str, Node] = {}
        node_id = (
            _resolve_role_node_id(value, resource_map, named)
            if _resolve_ref(value, resource_map)
            or (isinstance(value, str) and ":role/" in value)
            else ""
        )
        if node_id:
            return node_id, named.get(node_id), ""
        return outside_principal(value)

    # The account that each data source of the caller is about, by provider.
    callers: Dict[str, Any] = {}
    for _, content in parsed:
        for entry in _as_list(content.get("data")):
            found = entry.get("aws_caller_identity") if isinstance(entry, dict) else {}
            for name, body in (found or {}).items():
                _declare(callers, name, _provider(body))

    def of_other_provider(value: Any, resource: Dict[str, Any]) -> bool:
        """Whether a value names the caller of another provider, which can be
        another account than the one of the resource."""
        return isinstance(value, str) and any(
            callers.get(name, own) != own
            for own in [_provider(resource)]
            for name in CALLER_NAME.findall(value)
        )

    def principal_for(resource: Dict[str, Any]) -> Callable[[Any], Any]:
        def principal(value: Any) -> tuple[str, Node | None, str]:
            if of_other_provider(value, resource):
                return "", None, PRINCIPAL
            return named_principal(value)

        return principal

    def endpoint_groups(value: str) -> list[str] | None:
        """The security groups of a VPC endpoint that a network policy lists."""
        node_id = declared(value, VPC_ENDPOINT)
        if node_id:
            # Nothing but its groups is related to an endpoint.
            return [edge.from_node for edge in edges if edge.to_node == node_id]
        # The groups of an endpoint of another stack are not in the scan.
        return None if "${" in follow(value) else []

    for collection in collection_policies.collections:
        collection.name = written_out(collection.name, stated)
    edges.extend(
        collection_policies.relate(
            nodes_by_id,
            lambda principal: named_principal(follow(principal, ROLE_DATA)),
            endpoint_groups,
        )
    )
    for owner, code, message in collection_policies.gaps:
        record_gap(owner, code, message)

    def switches(
        resource: Dict[str, Any], certain: bool, why: str = MAY_NOT_APPLY
    ) -> Dict[str, Any]:
        """What each argument of a public access block says. An argument that
        is on counts as not known where the block may not apply."""
        found: Dict[str, Any] = {}
        for argument in BLOCK_ARGUMENTS:
            value = resource.get(argument)
            if value is None:
                continue
            if not isinstance(value, bool):
                found[argument] = (
                    UNDECIDED,
                    f"{argument} is not a literal boolean",
                )
            else:
                found[argument] = (UNDECIDED, why) if value and not certain else value
        return found

    def expansion(resource: Dict[str, Any]) -> tuple[Any, Any]:
        """What decides how many of a resource there are."""
        return resource.get("count"), resource.get("for_each")

    expansions = {
        resource_map[f"{BUCKET}.{name}"]: expansion(resource)
        for kind, _, name, resource in access_resources
        if kind == BUCKET
    }

    def is_every(resource: Dict[str, Any], certain: bool, node_id: str) -> bool:
        """Whether a block is for every instance of a bucket. They have one
        node, so a block for some of them closes none."""
        written = expansions.get(node_id, (None, None))
        if written == expansion(resource):
            return True
        if not certain:
            return False
        if written == (None, None):
            return True
        if values is None or None not in written:
            return False
        count, each = written
        known, sure = values.of(count if each is None else each)
        alone = (
            known == 1
            if each is None
            else isinstance(known, (list, dict)) and len(known) == 1
        )
        return sure and alone

    for resource_type, file_path, resource_name, resource in access_resources:
        owner = {
            "file": file_path,
            "resource_name": resource_name,
            "address": f"{resource_type}.{resource_name}",
        }
        evidence = [Evidence(file=file_path, resource_name=resource_name)]
        account = scope, str(resource.get("provider"))
        count, each = expansion(resource)
        # A count that is worked out can be zero, and a for_each empty.
        certain = each is None and (count is None or (type(count) is int and count > 0))
        if resource_type == ACCOUNT_BLOCK:
            account_id = resource.get("account_id")
            certain = certain and (
                account_id is None
                or (
                    isinstance(account_id, str)
                    and CALLER_ID.fullmatch(account_id) is not None
                    and not of_other_provider(account_id, resource)
                )
            )
            access.add_account_block(account, owner, switches(resource, certain))
            continue
        if resource_type == BUCKET:
            node_id = resource_map[f"{BUCKET}.{resource_name}"]
            targets = [(BUCKET, node_id, resource_name)]
        else:
            kind = POLICY_OF.get(resource_type, OF_BUCKET)
            targets = access_targets(kind, resource.get(kind.argument))
        if not targets:
            record_gap(owner, POLICY_UNRESOLVED, UNKNOWN_TARGET)
            continue
        for target in targets:
            if resource_type == BLOCK:
                access.add_block(
                    target,
                    owner,
                    # One that is expanded like its bucket is there whenever
                    # the bucket is.
                    switches(
                        resource,
                        is_every(resource, certain, target[1]),
                        FOR_SOME if certain else MAY_NOT_APPLY,
                    ),
                    {
                        argument: plain(resource[argument])
                        for argument in BLOCK_ARGUMENTS
                        if resource.get(argument) is not None
                    },
                )
            policy = POLICY_OF.get(resource_type, OF_BUCKET).document
            if resource_type in POLICY_OF or resource.get(policy) is not None:
                value = follow(resource.get(policy))
                metadata, _ = policy_metadata(value, policy_sources)
                # The flags are of a policy that a role has.
                metadata.pop("privileges", None)
                access.add_policy(
                    target,
                    owner,
                    evidence,
                    account,
                    with_principals(
                        read_policy_document(value, policy_sources),
                        lambda principal: follow(principal, ROLE_DATA),
                    ),
                    metadata,
                    principal_for(resource),
                )
            canned = [follow(value) for value in setting_values(resource, CANNED)]
            groups = [
                follow(value)
                for path in (GRANTEES, BUCKET_GRANTEES)
                for value in setting_values(resource, path)
            ]
            if canned or groups or resource_type == ACL:
                access.add_acl(
                    target,
                    owner,
                    evidence,
                    account,
                    public_acl(canned, groups),
                    {
                        argument: resource.get(argument)
                        for argument in ("acl", "access_control_policy", "grant")
                        if resource.get(argument) is not None
                    },
                )

    # Process what the policy documents allow on buckets and tables. A trust
    # policy says who may use a role and grants nothing on a datastore.
    grantable = Declarations(granted, reserved, elsewhere, looked_up, related)
    databases = Databases(
        database(
            item["node_id"],
            item["type"],
            item["resource_name"],
            lambda argument, resource=item["resource"]: follow(resource.get(argument)),
        )
        for item in datastores
        if item["type"] in DATABASE_TYPES
    )
    for policy_node_id, (file_path, resource_name) in grant_documents.items():
        managed_grants[policy_node_id] = (
            nodes_by_id[policy_node_id].metadata.get("policy_statements"),
            (file_path, resource_name),
        )
    for policy_node_id, (statements, owner) in managed_grants.items():
        file_path, resource_name = owner
        found = policy_grants(statements, grantable, databases, follow)
        for node_id, node in found.named.items():
            nodes_by_id.setdefault(node_id, node)
        edges.extend(
            grant_edges(
                policy_node_id,
                [Evidence(file=file_path, resource_name=resource_name)],
                found,
            )
        )
        gaps.extend(
            CoverageGap(UNRESOLVED, file_path, resource_name, message)
            for message in gap_messages(found)
        )

    if instances:
        instances.label(edges, nodes_by_id)
    deduped_edges = list(
        {(e.from_node, e.to_node, e.type, e.reason): e for e in edges}.values()
    )
    return (
        list(nodes_by_id.values()),
        deduped_edges,
        gaps,
        declarations,
        len(unmodeled),
        granted,
    )


def replacing_file(file_path: str, present: Any) -> str:
    """The file that OpenTofu loads in place of this one, or "".

    Terraform does not load a .tofu file at all, so which of the two holds
    the configuration depends on the tool, which a scan does not know.
    """
    for kept, replaced in REPLACED_ENDINGS:
        if file_path.endswith(replaced):
            twin = file_path.removesuffix(replaced) + kept
            if twin in present:
                return twin
    return ""


# A UTF-8 byte order mark, as the text of a file holds it once decoded.
BYTE_ORDER_MARK = "\ufeff"


def read_configuration(file_path: str, source: str) -> dict:
    """The blocks of one configuration file, whatever its syntax.

    Terraform and OpenTofu skip one byte order mark at the start of a file in
    their own language, and refuse a file in the JSON syntax that starts with
    one. A scan does the same, so that it reads what the tools apply and does
    not read a file that they reject.
    """
    json_syntax = file_path.endswith(JSON_ENDINGS)
    if source.startswith(BYTE_ORDER_MARK):
        if json_syntax:
            raise ValueError(
                f"{file_path}: starts with a byte order mark, which Terraform "
                "and OpenTofu refuse in the JSON syntax"
            )
        # The mark is no line of the file, so the line numbers stay right.
        source = source[len(BYTE_ORDER_MARK) :]
    try:
        if json_syntax:
            return load_configuration(source)
        return _load_hcl(source)
    except NotConfiguration:
        raise
    except Exception as exc:
        line = getattr(exc, "line", None) or getattr(exc, "lineno", None)
        location = f":{line}" if isinstance(line, int) and line > 0 else ""
        raise ValueError(
            f"{file_path}{location}: cannot parse Terraform input"
        ) from exc


def parse_terraform_files(
    path: str, exclusions: PathExclusions = NO_EXCLUSIONS
) -> BoundaryGraph:
    inputs: set[str] = set()
    modules: Dict[str, list[tuple[str, dict]]] = {}
    gaps: list[CoverageGap] = []
    readers = dict(source_readers(path, SOURCE_ENDINGS, exclusions))
    for file_path, read in readers.items():
        replacement = replacing_file(file_path, readers)
        if replacement:
            # Reading both would declare everything twice, and reading only
            # the one OpenTofu loads leaves this one unseen where Terraform
            # applies the directory. It is not evaluated, and the gap stands
            # until the file is removed or excluded.
            gaps.append(
                CoverageGap(
                    "terraform.file_shadowed",
                    file_path,
                    file_path,
                    f"OpenTofu loads {posixpath.basename(replacement)} in "
                    "place of this file, so it is not read",
                    # One that cannot be read ends no scan.
                    digest(read_beside(path, exclusions, file_path)),
                )
            )
            continue
        text = read()
        try:
            content = read_configuration(file_path, text)
        except NotConfiguration as exc:
            gaps.append(
                CoverageGap(
                    "terraform.file_format_unsupported",
                    file_path,
                    file_path,
                    f"File is not a configuration in the JSON syntax ({exc}) "
                    "and is not read",
                    digest(text),
                )
            )
            continue
        inputs.add(file_path)
        modules.setdefault(posixpath.dirname(file_path), []).append(
            (file_path, content)
        )

    nodes_by_id: Dict[str, Node] = {}
    edges: Dict[tuple, Edge] = {}
    declared: Dict[str, list[tuple[str, str]]] = {}
    unmodeled = 0
    # A bucket or table that the scan path itself declares has no directory
    # in its ID, like one that a statement of another directory names. The
    # two are one node, which is right when the declared one carries that
    # name. One that is labeled with a name it does not carry must not stand
    # for the bucket or table of that name, so its ID is kept from them.
    reserved: set[str] = set()
    values = {
        scope: Values(content for _, content in parsed)
        for scope, parsed in modules.items()
    }
    read_file = partial(read_beside, path, exclusions)
    read_json = cache(partial(read_policy_file, read_file))
    sources = Sources(modules, read_file)
    moved_blocks = MovedBlocks(modules)
    instances: Dict[str, Instances] = {}
    for scope, parsed in modules.items():
        there, instances[scope] = expand(parsed, values[scope])
        modules[scope] = write_out(there, values[scope])
    elsewhere = buckets_by_name(modules)
    access = ResourceAccess()
    bindings: list[Binding] = []
    for scope in sorted(modules):
        members = declared_in_source(modules[scope], named_values(modules[scope]))
        bindings += account_bindings(members)
        nodes, module_edges, module_gaps, declarations, count, granted = _parse_module(
            modules[scope],
            scope,
            frozenset(reserved),
            elsewhere,
            access,
            values[scope],
            instances[scope],
            sources.content,
            read_json,
        )
        if not scope:
            reserved.update(item.node_id for item in granted if item.name != item.label)
        projects = project_roles(members)
        instances[scope].label(projects.edges, nodes_by_id)
        nodes = [*nodes, *projects.nodes]
        module_edges = [*module_edges, *projects.edges]
        module_gaps = without_settled(module_gaps, projects.settled)
        unmodeled += count - len(projects.settled)
        for node in nodes:
            existing = nodes_by_id.get(node.id)
            # A declaration takes precedence over a node that another
            # directory only refers to, for example a role named by its ARN.
            if existing is None or (node.evidence and not existing.evidence):
                nodes_by_id[node.id] = node
        for edge in module_edges:
            edges.setdefault(
                (edge.from_node, edge.to_node, edge.type, edge.reason), edge
            )
        gaps.extend(module_gaps)
        for node_id, file_path, address in declarations:
            declared.setdefault(node_id, []).append((file_path, address))

    exposed = access.relate(nodes_by_id)
    for uncertain in instances.values():
        uncertain.label(exposed, nodes_by_id)
    for edge in exposed:
        edges.setdefault((edge.from_node, edge.to_node, edge.type, edge.reason), edge)
    gaps.extend(
        CoverageGap(
            code,
            owner["file"],
            owner["resource_name"],
            message,
            sources.content(owner["file"], owner["address"]),
        )
        for owner, code, message in access.gaps
    )

    for uncertain in instances.values():
        uncertain.record(
            nodes_by_id,
            (
                (node_id, file_path, address)
                for node_id, records in declared.items()
                for file_path, address in records
            ),
        )

    for node_id, records in declared.items():
        if len(records) > 1:
            # Override files, a repeated block, or a directory named like an
            # ID segment. The merged node hides which resource a change is in.
            gaps.extend(
                CoverageGap(
                    "terraform.node_id_collision",
                    file_path,
                    address,
                    f"Node {node_id} is declared more than once and is merged",
                    sources.content(file_path, address),
                )
                for file_path, address in records
            )

    return BoundaryGraph(
        nodes=list(nodes_by_id.values()),
        edges=list(edges.values()),
        coverage=ScanCoverage.collect(
            inputs, gaps, ("terraform-source",) if inputs else (), unmodeled
        ),
        bindings=bindings,
        moved=moved_blocks.of(declared, scoped),
    )
