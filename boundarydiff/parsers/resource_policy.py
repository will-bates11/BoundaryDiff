"""The policies on buckets and tables themselves, and the ACLs of buckets.

IAM policies say what a role may reach. The policy of a bucket or a table says
who may reach it, which can be everyone, another account, or a role. The ACL
of a bucket can let everyone in as well. A public access block of the bucket
or of the account takes a public policy or a public ACL out of effect.

- restrict_public_buckets leaves a public policy to the account of the bucket
  and to AWS services. AWS does not count a policy as public that admits only
  a narrow range of addresses, so such a policy stays in effect.
- ignore_public_acls does the same for an ACL.
- block_public_policy and block_public_acls only refuse a policy or an ACL
  that is new. One that a bucket has stays in effect, so they close nothing.

AWS refuses every public policy on a table and on the other datastores here,
so none of those is ever public.

What a Deny or a Condition takes away from a principal that a statement names
is not evaluated, as for the statements of an IAM policy. Where a statement
names everyone, a Condition on a fixed organization, account, VPC or the like
says who is let in, and that is related in place of the internet.
"""

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

from boundarydiff.model.boundary import (
    Admits,
    Edge,
    EdgeType,
    Evidence,
    ExposureState,
    Node,
    NodeType,
)
from boundarydiff.parsers.domain_access import (
    ACCESS_POINT,
    CONDITION,
    PRINCIPAL,
    UNDECIDED,
    admitted,
    is_star,
    limits,
    policies_hash,
    values_of,
)
from boundarydiff.parsers.iam_datastores import (
    BUCKET,
    DIRECTORY_BUCKET,
    GRANTED_TYPES,
    NAME,
    access_kinds,
)
from boundarydiff.parsers.terraform_datastores import public_access_edge

TABLE = "aws_dynamodb_table"
ACL = "aws_s3_bucket_acl"
BLOCK = "aws_s3_bucket_public_access_block"
ACCOUNT_BLOCK = "aws_s3_account_public_access_block"
TABLE_BUCKET = "aws_s3tables_table_bucket"


@dataclass(frozen=True)
class PolicyOf:
    """What a resource that applies to a datastore says about which one."""

    resource_types: tuple[str, ...]
    # The argument that names the datastore, by its ARN or by its name.
    argument: str
    # The attributes of the datastore that are such a value.
    attributes: frozenset[str]
    # The argument that holds the policy.
    document: str = "policy"

    @property
    def by_arn(self) -> bool:
        return self.argument.endswith("_arn")


OF_BUCKET = PolicyOf((BUCKET,), "bucket", frozenset({"bucket", "id"}))
# The resources that hold the policy of a datastore.
POLICY_OF = {
    "aws_s3_bucket_policy": PolicyOf(
        (BUCKET, DIRECTORY_BUCKET), "bucket", OF_BUCKET.attributes
    ),
    "aws_dynamodb_resource_policy": PolicyOf(
        (TABLE,), "resource_arn", frozenset({"arn"})
    ),
    "aws_dsql_cluster_policy": PolicyOf(
        ("aws_dsql_cluster",), "identifier", frozenset({"identifier"})
    ),
    "aws_s3tables_table_bucket_policy": PolicyOf(
        (TABLE_BUCKET,), "table_bucket_arn", frozenset({"arn"}), "resource_policy"
    ),
    # The policy of one table. The bucket that the table is in is the node.
    "aws_s3tables_table_policy": PolicyOf(
        (TABLE_BUCKET,), "table_bucket_arn", frozenset({"arn"}), "resource_policy"
    ),
    "aws_s3vectors_vector_bucket_policy": PolicyOf(
        ("aws_s3vectors_vector_bucket",),
        "vector_bucket_arn",
        frozenset({"vector_bucket_arn"}),
    ),
}
# The name of every directory bucket ends with this, and that of no other.
DIRECTORY_SUFFIX = "--x-s3"
ACCESS_TYPES = frozenset({ACL, BLOCK, ACCOUNT_BLOCK, *POLICY_OF})

RESTRICT = "restrict_public_buckets"
IGNORE = "ignore_public_acls"
BLOCK_ARGUMENTS = ("block_public_acls", "block_public_policy", IGNORE, RESTRICT)
CANNED = ("acl",)
# Where an ACL that is written as grants names a group, on the ACL resource
# and on the bucket itself.
GRANTEES = ("access_control_policy", "grant", "grantee", "uri")
BUCKET_GRANTEES = ("grant", "uri")
PUBLIC_ACLS = frozenset({"public-read", "public-read-write", "authenticated-read"})
# Everyone, and everyone with an AWS account.
PUBLIC_GROUPS = frozenset(
    f"http://acs.amazonaws.com/groups/global/{group}"
    for group in ("AllUsers", "AuthenticatedUsers")
)

SUBJECT = "Resource policy"
POLICY_BASIS = "Terraform resource policy that lets everyone in"
ACL_BASIS = "Terraform bucket ACL that lets everyone in"
UNRESOLVED_BASIS = "Terraform bucket access unresolved"
REASONS = {
    EdgeType.READS: "Resource policy allows reading",
    EdgeType.WRITES: "Resource policy allows writing",
}
UNRESOLVED = "terraform.resource_policy_unresolved"
UNKNOWN_TARGET = "The datastore of this resource is not known"
ACL_NOT_WRITTEN = "Bucket ACL is not written out"
MAY_NOT_APPLY = (
    "Whether this public access block applies to the account of the scan, or "
    "exists, is not known"
)
FOR_SOME = (
    "Whether this public access block is for every instance of its bucket is not known"
)

# The key of a Condition -> what a node calls the value. Any other key that is
# read holds or names an account.
LIMITED_TO = {
    "aws:principalorgid": "aws_organization",
    "aws:sourcearn": "aws_resource",
    "aws:sourcevpc": "aws_vpc",
    "aws:sourcevpce": "aws_vpc_endpoint",
}

PARTITION = r"arn:(?:[\w-]+|\$\{[^{}]*\}):iam::"
ACCOUNT = re.compile(rf"(?:{PARTITION})?([0-9]{{12}})(?::root)?")
CALLER = (
    r"\$\{\s*data\.aws_caller_identity\.[A-Za-z_][\w-]*(?:\[[^\[\]]*\])?"
    r"\.account_id\s*\}"
)
CALLER_ID = re.compile(CALLER)
CALLER_NAME = re.compile(r"\bdata\.aws_caller_identity\.([A-Za-z_][\w-]*)")
# The account that Terraform runs in. Letting it in leaves the decision to the
# IAM policies of that account, which are read as such.
OWN_ACCOUNT = re.compile(rf"(?:{PARTITION})?{CALLER}(?::root)?")
Gap = tuple[str, str]
# The node of a principal and what to add for it, or what is wrong. Nothing at
# all is a principal that is not related.
Resolved = tuple[str, Node | None, str]


def named_datastore(target: PolicyOf, text: str) -> tuple[str, str]:
    """The type and the name of the datastore that a value names. The name is
    empty where it names none."""
    resource_type = target.resource_types[0]
    if target.by_arn:
        name = ""
        kind = GRANTED_TYPES[resource_type]
        parts = text.split(":", 5)
        if len(parts) == 6 and (parts[0], parts[2]) == ("arn", kind.service):
            resource = parts[5]
            if resource.startswith(kind.prefix):
                name = resource[len(kind.prefix) : kind.end(resource)]
    else:
        name = text
        if DIRECTORY_BUCKET in target.resource_types and name.endswith(
            DIRECTORY_SUFFIX
        ):
            resource_type = DIRECTORY_BUCKET
    return resource_type, name if NAME.fullmatch(name) else ""


def outside_principal(value: Any) -> Resolved:
    """An AWS principal that is no role: an account, or anything else."""
    if not isinstance(value, str):
        return "", None, PRINCIPAL
    if OWN_ACCOUNT.fullmatch(value):
        return "", None, ""
    account = ACCOUNT.fullmatch(value)
    if account:
        node_id, name = f"identity:aws_account:{account.group(1)}", account.group(1)
    elif "${" in value or "%{" in value:
        return "", None, PRINCIPAL
    else:
        node_id, name = f"identity:aws_principal:{value}", value
    return node_id, Node(node_id, NodeType.IDENTITY, name, {}), ""


def limited_to(key: str, value: str, principal: Callable[[Any], Resolved]) -> Resolved:
    """What a value of a Condition lets in, for a key of LIMITING_KEYS.

    principal gives the node of a principal that is named by its ARN.
    """
    if key == "aws:principalarn":
        return principal(value)
    point = ACCESS_POINT.fullmatch(value)
    if key == "s3:dataaccesspointarn" and point:
        # Who may use an access point is up to the account that has it.
        value = point.group(1)
    node_id = f"identity:{LIMITED_TO.get(key, 'aws_account')}:{value}"
    return node_id, Node(node_id, NodeType.IDENTITY, value, {}), ""


def with_principals(document: Any, follow: Callable[[Any], Any]) -> Any:
    """A document with what each principal of its statements stands for.

    follow gives the value in place of a local.
    """
    if not isinstance(document, dict):
        return document
    statements = []
    for statement in values_of(document.get("Statement")):
        named = statement.get("Principal") if isinstance(statement, dict) else None
        if isinstance(named, dict):
            listed = [follow(value) for value in values_of(named.get("AWS"))]
            named = {**named, "AWS": listed}
        elif named is not None:
            named = follow(named)
        if named is not None:
            statement = {**statement, "Principal": named}
        statements.append(statement)
    return {**document, "Statement": statements} if statements else document


def public_acl(canned: list, groups: list) -> bool | None:
    """Whether an ACL lets everyone in, or None where that is not known.

    Each list holds what is written: anything but a string is a value that is
    not known, and so is a string that Terraform fills in.
    """
    if any(
        isinstance(value, str) and value in public
        for listed, public in ((canned, PUBLIC_ACLS), (groups, PUBLIC_GROUPS))
        for value in listed
    ):
        return True
    known = all(
        isinstance(value, str) and "${" not in value for value in canned + groups
    )
    return False if known else None


@dataclass
class _Policy:
    owner: Any
    evidence: list[Evidence]
    scope: Any
    # What the policy says, or anything but a mapping where it is not known.
    document: Any
    # What the node of the bucket or table records for it.
    metadata: dict[str, Any]
    principal: Callable[[Any], Resolved]
    gap: Gap | None


@dataclass
class _Acl:
    owner: Any
    evidence: list[Evidence]
    scope: Any
    public: bool | None
    written: Any
    gap: Gap | None


@dataclass
class _Block:
    owner: Any
    # Argument -> whether it is on, or the gap where that is not known. An
    # argument that is not set is off and left out.
    switches: dict[str, bool | Gap]
    written: dict[str, Any] = field(default_factory=dict)


@dataclass
class _Resource:
    resource_type: str
    name: str
    policies: list[_Policy] = field(default_factory=list)
    acls: list[_Acl] = field(default_factory=list)
    blocks: list[_Block] = field(default_factory=list)


class ResourceAccess:
    """Who the policies and ACLs of a whole scan let into its buckets and
    tables.

    A policy, an ACL and a block of one bucket can be in different files,
    directories and modules, so all of them are read before any is evaluated.
    A scope stands for one account: the directory or plan and its provider.
    """

    def __init__(self) -> None:
        self.resources: dict[str, _Resource] = {}
        self.accounts: dict[Any, list[_Block]] = {}
        self.gaps: list[tuple[Any, str, str]] = []

    def _of(self, resource_type: str, node_id: str, name: str) -> _Resource:
        return self.resources.setdefault(node_id, _Resource(resource_type, name))

    def add_policy(
        self,
        target: tuple[str, str, str],
        owner: Any,
        evidence: list[Evidence],
        scope: Any,
        document: Any,
        metadata: dict[str, Any],
        principal: Callable[[Any], Resolved],
        gap: Gap | None = None,
    ) -> None:
        """target is the type, the node ID and the name of the datastore."""
        self._of(*target).policies.append(
            _Policy(owner, evidence, scope, document, metadata, principal, gap)
        )

    def add_acl(
        self,
        target: tuple[str, str, str],
        owner: Any,
        evidence: list[Evidence],
        scope: Any,
        public: bool | None,
        written: Any,
        gap: Gap | None = None,
    ) -> None:
        self._of(*target).acls.append(
            _Acl(owner, evidence, scope, public, written, gap)
        )

    def add_block(
        self,
        target: tuple[str, str, str],
        owner: Any,
        switches: dict[str, bool | Gap],
        written: dict[str, Any],
    ) -> None:
        self._of(*target).blocks.append(_Block(owner, switches, written))

    def add_account_block(
        self, scope: Any, owner: Any, switches: dict[str, bool | Gap]
    ) -> None:
        self.accounts.setdefault(scope, []).append(_Block(owner, switches))

    def _switch(
        self, resource: _Resource, scope: Any, argument: str
    ) -> tuple[bool | None, tuple[Any, Gap] | None]:
        """Whether a block turns an argument on for a bucket. The most
        restrictive of the bucket and the account counts."""
        found = [
            (block.owner, block.switches.get(argument, False))
            for block in resource.blocks + self.accounts.get(scope, [])
        ]
        if any(value is True for _, value in found):
            return True, None
        for owner, value in found:
            if isinstance(value, tuple):
                return None, (owner, value)
        return False, None

    def _exposure(
        self, node_id: str, resource: _Resource, nodes: dict[str, Node]
    ) -> list[Edge]:
        """The relationship from the internet, where there is or may be one."""
        service = GRANTED_TYPES[resource.resource_type].service
        # Who is let in, and the evidence and basis of it.
        open_to: dict[Admits, tuple[list[Evidence], str]] = {}
        undecided: list[tuple[Any, Gap]] = []

        def let_in(admits: Admits, evidence: list[Evidence], basis: str) -> None:
            # The first basis counts. Every resource that opens it is evidence,
            # because one of them can be left out by a variable.
            found, first = open_to.get(admits, ([], basis))
            open_to[admits] = found + evidence, first

        doubtful: list[Evidence] = []
        for policy in resource.policies:
            admits, cause = admitted(policy.document, SUBJECT, service)
            restricted, unread = (
                self._switch(resource, policy.scope, RESTRICT)
                if resource.resource_type == BUCKET
                else (True, None)
            )
            conditional = cause == f"{SUBJECT} {CONDITION}"
            gap = policy.gap or (UNDECIDED if conditional else UNRESOLVED, cause)
            if admits is None and not conditional:
                # Whom it names is not known either, whatever a block does.
                self.gaps.append((policy.owner, *gap))
            if admits == Admits.ADDRESSES:
                let_in(admits, policy.evidence, POLICY_BASIS)
            elif restricted or admits == Admits.PRINCIPALS:
                continue
            elif admits is None:
                doubtful = doubtful or policy.evidence
                undecided.append((policy.owner, gap))
            elif unread:
                doubtful = doubtful or policy.evidence
                undecided.append(unread)
            else:
                let_in(admits, policy.evidence, POLICY_BASIS)
        for acl in resource.acls:
            ignored, unread = self._switch(resource, acl.scope, IGNORE)
            if ignored or acl.public is False:
                continue
            if acl.public is None or unread:
                doubtful = doubtful or acl.evidence
                undecided.append(
                    (acl.owner, acl.gap or (UNDECIDED, ACL_NOT_WRITTEN))
                    if acl.public is None or unread is None
                    else unread
                )
            else:
                let_in(Admits.ANYONE, acl.evidence, ACL_BASIS)
        if undecided and Admits.ANYONE not in open_to:
            self.gaps.extend((owner, *gap) for owner, gap in undecided)
            state, admits, found = ExposureState.UNKNOWN, None, (doubtful, "")
        elif open_to:
            state = ExposureState.PUBLIC
            admits = Admits.ANYONE if Admits.ANYONE in open_to else Admits.ADDRESSES
            found = open_to[admits]
        else:
            return []
        evidence, basis = found
        return [
            public_access_edge(
                node_id, state, basis, evidence, nodes, UNRESOLVED_BASIS, admits
            )
        ]

    @staticmethod
    def _let_in(
        statement: dict, principal: Callable[[Any], Resolved]
    ) -> Iterator[Resolved]:
        """Who an Allow statement lets in, apart from the internet, which
        _exposure relates."""
        named = statement.get("Principal")
        values = values_of(named.get("AWS") if isinstance(named, dict) else named)
        everyone = "NotPrincipal" in statement
        for value in values:
            if is_star(value):
                everyone = True
            else:
                yield principal(value)
        if everyone:
            for key, value in limits(statement.get("Condition")):
                yield limited_to(key, value, principal)

    def _principals(
        self, node_id: str, resource: _Resource, nodes: dict[str, Node]
    ) -> list[Edge]:
        """The relationships from the principals that the statements name."""
        service = GRANTED_TYPES[resource.resource_type].service
        edges = []
        for policy in resource.policies:
            document = policy.document if isinstance(policy.document, dict) else {}
            for statement in values_of(document.get("Statement")):
                if not isinstance(statement, dict) or statement.get("Effect") == "Deny":
                    continue
                kinds = access_kinds(statement, service)
                if not kinds:
                    continue
                for who, node, problem in self._let_in(statement, policy.principal):
                    if problem:
                        self.gaps.append(
                            (policy.owner, UNRESOLVED, f"{SUBJECT} {problem}")
                        )
                    if not who:
                        continue
                    if node is not None:
                        nodes.setdefault(who, node)
                    edges.extend(
                        Edge(
                            from_node=who,
                            to_node=node_id,
                            type=kind,
                            evidence=policy.evidence,
                            reason=REASONS[kind],
                        )
                        for kind in sorted(kinds, key=lambda item: item.value)
                    )
        return edges

    @staticmethod
    def _metadata(resource: _Resource) -> dict[str, Any]:
        """What the node records, so that every edit is a change."""
        metadata: dict[str, Any] = {}
        if len(resource.policies) == 1:
            metadata.update(resource.policies[0].metadata)
        elif resource.policies:
            # Statements of two documents are not compared with those of one.
            metadata["policy_sha256"] = policies_hash(
                [policy.metadata for policy in resource.policies]
            )
        if resource.acls:
            metadata["acl_sha256"] = policies_hash(
                [acl.written for acl in resource.acls]
            )
        if resource.blocks:
            metadata["public_access_block"] = {
                argument: value
                for block in resource.blocks
                for argument, value in block.written.items()
            }
        return metadata

    def relate(self, nodes: dict[str, Node]) -> list[Edge]:
        """Evaluate every bucket and table. The gaps to record are then in
        gaps, each as where, code and message.

        One that is not declared has a node by its name.
        """
        edges = []
        for node_id, resource in sorted(self.resources.items()):
            nodes.setdefault(
                node_id, Node(node_id, NodeType.DATASTORE, resource.name, {})
            )
            nodes[node_id].metadata.update(self._metadata(resource))
            edges.extend(self._exposure(node_id, resource, nodes))
            edges.extend(self._principals(node_id, resource, nodes))
        return edges
