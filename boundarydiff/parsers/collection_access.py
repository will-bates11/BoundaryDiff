"""OpenSearch Serverless collections and the policies that name them.

A collection is in no security group and has no public setting of its own. A
network policy of the account names collections, by name or by the start of
one, and says whether they are on the internet. Where several name a
collection, one that makes it public decides.

A private one is reached through the VPC endpoints that its policies list. The
security groups of an endpoint decide who gets that far, so the collection is
related to them as a datastore in them is.

A collection never lets in a request that nobody signed: a data access policy
names the IAM principals and the SAML identities that may use it. So a public
one admits principals, and each of them is related to the collection. AWS also
asks for aoss:APIAccessAll in an IAM policy of the principal, which is not
evaluated. The node records a hash of the policies that name it, so that an
edit of one is a change.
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
)
from boundarydiff.parsers.domain_access import policies_hash
from boundarydiff.parsers.iam_datastores import access_kinds
from boundarydiff.parsers.resource_policy import Resolved
from boundarydiff.parsers.terraform_datastores import (
    membership_edge,
    public_access_edge,
)

COLLECTION = "aws_opensearchserverless_collection"
SECURITY_POLICY = "aws_opensearchserverless_security_policy"
ACCESS_POLICY = "aws_opensearchserverless_access_policy"
VPC_ENDPOINT = "aws_opensearchserverless_vpc_endpoint"
COLLECTION_TYPES = frozenset({COLLECTION, SECURITY_POLICY, ACCESS_POLICY})
NAME_ARGUMENT = "name"
POLICY_ARGUMENT = "policy"
# The type of a security policy that says how the data is encrypted. It lets
# nobody in and is not read.
ENCRYPTION = "encryption"

PUBLIC_BASIS = "Terraform network policy with AllowFromPublic"
UNRESOLVED_BASIS = "Terraform collection network policy unresolved"
NETWORK_HASH = "network_policy_sha256"
ACCESS_HASH = "access_policy_sha256"

UNDECIDED = "terraform.datastore_public_access_unresolved"
UNRESOLVED = "terraform.collection_policy_unresolved"
NOT_WRITTEN = "Network policy is not written out"
SHAPE = "Network policy has a part that cannot be read"
RESOURCE = "Network policy has a Resource that may name a collection of the scan"
ALLOW = "Network policy has an AllowFromPublic that is not a literal boolean"
NO_POLICY = (
    "No network policy that was read names this collection, so whether it is "
    "on the internet is not known"
)
NO_COLLECTION = "This policy names no collection that is declared with it"
ENDPOINT = "Network policy has a VPC endpoint that cannot be resolved"
ACCESS_NOT_WRITTEN = "Data access policy is not written out"
ACCESS_SHAPE = "Data access policy has a part that cannot be read"
ACCESS_RESOURCE = (
    "Data access policy has a Resource that may name a collection of the scan"
)
SERVICE = "aoss"
REASONS = {
    EdgeType.READS: "Data access policy allows reading",
    EdgeType.WRITES: "Data access policy allows writing",
}

# The kinds of resource in a rule, each followed by the name of a collection.
KINDS = ("collection", "index", "model")
INTERPOLATION = re.compile(r"\$\{[^{}]*\}")
ATOM = re.compile(r"\$\{[^{}]*\}|.", re.S)
# What the text of a name is written out to at most, and in how many rounds.
# AWS takes 32 characters. Locals that repeat each other grow without end.
MAX_NAME = 1024
MAX_ROUNDS = 10

Gap = tuple[str, str]


@dataclass
class Collection:
    # What the caller records a gap at.
    owner: Any
    node_id: str
    # The name as it is written, or None where it is not known.
    name: str | None
    evidence: list[Evidence] = field(default_factory=list)
    # The gap for a name that is not known.
    gap: Gap | None = None


@dataclass
class Policy:
    owner: Any
    # The list of entries, or anything else where it cannot be read.
    document: Any
    # What stands for the document in the hash.
    hashed: Any
    # The gap for a document that is not known.
    gap: Gap | None = None
    evidence: list[Evidence] = field(default_factory=list)


@dataclass
class Outcome:
    """What the policies say about one collection."""

    collection: Collection
    # None where only VPC endpoints and services reach it.
    state: ExposureState | None
    metadata: dict[str, str] = field(default_factory=dict)
    # The SourceVPCEs of each entry that keeps the collection private, with
    # the policy of the entry.
    endpoints: list[tuple[Policy, Any]] = field(default_factory=list)


def written_out(text: Any, stands_for: Callable[[str], Any]) -> str | None:
    """A name with each reference that the source states in its place.

    stands_for gives the value of one reference, or the reference itself.
    """
    if not isinstance(text, str):
        return None

    def replaced(match: re.Match) -> str:
        value = stands_for(match.group())
        # A long value is left alone here, before it is repeated.
        fits = isinstance(value, str) and len(value) <= MAX_NAME
        return value if fits else match.group()

    result = text
    for _ in range(MAX_ROUNDS):
        following = INTERPOLATION.sub(replaced, result)
        if following == result:
            return result
        if len(following) > MAX_NAME:
            break
        result = following
    return text


def names(pattern: str, name: str | None) -> bool | None:
    """Whether a pattern names a collection, or None where that is not known.

    A star at the end stands for any characters. What Terraform fills in is
    compared as it is written: the same reference has the same value.
    """
    prefix = pattern.endswith("*")
    pattern = pattern[:-1] if prefix else pattern
    if prefix and not pattern:
        return True
    if name is None:
        return None
    if pattern == name or (prefix and name.startswith(pattern)):
        return True
    if "${" not in pattern + name:
        return False
    if any("${" in INTERPOLATION.sub("", text) for text in (pattern, name)):
        # An expression with braces in it is not told apart from text.
        return None
    left, right = ATOM.findall(pattern), ATOM.findall(name)
    shared = 0
    while shared < min(len(left), len(right)) and left[shared] == right[shared]:
        shared += 1
    # What the two go on with. A character and another one, or nothing, make
    # them differ. An interpolation can stand for either.
    following = left[shared : shared + 1] + right[shared : shared + 1]
    if any(atom.startswith("${") for atom in following):
        return None
    return False


def _named(resource: Any, name: str | None, kinds: tuple[str, ...]) -> bool | None:
    """Whether the Resource of a rule names a collection."""
    if not isinstance(resource, str):
        return None
    kind, slash, rest = resource.partition("/")
    if not slash or kind not in kinds:
        return None if "${" in resource else False
    # The name of an index or a model follows that of the collection. A slash
    # inside an interpolation is no end of the name.
    end = INTERPOLATION.sub(lambda match: "_" * len(match.group()), rest).find("/")
    return names(rest if kind == KINDS[0] or end < 0 else rest[:end], name)


def _entries(policy: Policy) -> list | None:
    if isinstance(policy.document, dict):
        return [policy.document]
    return policy.document if isinstance(policy.document, list) else None


def _resources(entry: Any) -> list[str] | None:
    """Every Resource of the rules of an entry, or None for another shape."""
    rules = entry.get("Rules") if isinstance(entry, dict) else None
    if not isinstance(rules, list) or not rules:
        return None
    found: list[str] = []
    for rule in rules:
        listed = rule.get("Resource") if isinstance(rule, dict) else None
        if not isinstance(listed, list) or not all(
            isinstance(item, str) for item in listed
        ):
            return None
        found.extend(listed)
    return found


def _any(answers: Iterator[bool | None]) -> bool | None:
    """True where one answer is, and None where one that is not known could be."""
    found = set(answers)
    return True if True in found else None if None in found else False


class Policies:
    """The collections of one directory or one plan and its policies."""

    def __init__(
        self, written: Callable[[Any], str | None] = lambda text: text
    ) -> None:
        """written gives a Resource with what the source states in place."""
        self.written = written
        self.collections: list[Collection] = []
        self.network: list[Policy] = []
        self.access: list[Policy] = []
        self.gaps: list[tuple[Any, str, str]] = []

    def _record(self, owner: Any, gap: Gap) -> None:
        self.gaps.append((owner, *gap))

    def _names(
        self, resources: list[str], collection: Collection, kinds: tuple[str, ...]
    ) -> bool | None:
        return _any(
            _named(self.written(item), collection.name, kinds) for item in resources
        )

    def _network(self, collection: Collection, used: set[int]) -> Outcome:
        """Whether a collection is on the internet."""
        public = private = False
        undecided: list[tuple[Any, Gap]] = []
        endpoints: list[tuple[Policy, Any]] = []
        hashed = []
        for index, policy in enumerate(self.network):
            entries = _entries(policy)
            if entries is None:
                undecided.append((policy.owner, policy.gap or (UNDECIDED, NOT_WRITTEN)))
                hashed.append(policy.hashed)
                used.add(index)
                continue
            counts = False
            for entry in entries:
                resources = _resources(entry)
                if resources is None:
                    undecided.append((policy.owner, (UNDECIDED, SHAPE)))
                    counts = True
                    continue
                named = self._names(resources, collection, KINDS[:1])
                counts = counts or named is not False
                allowed = entry.get("AllowFromPublic")
                if named is False:
                    continue
                if not isinstance(allowed, bool):
                    undecided.append((policy.owner, (UNDECIDED, ALLOW)))
                elif allowed and named:
                    public = True
                elif allowed:
                    undecided.append(
                        (policy.owner, collection.gap or (UNDECIDED, RESOURCE))
                    )
                elif named:
                    private = True
                    endpoints.append((policy, entry.get("SourceVPCEs")))
            if counts:
                hashed.append(policy.hashed)
                used.add(index)
        metadata = {NETWORK_HASH: policies_hash(hashed)} if hashed else {}
        if public:
            return Outcome(collection, ExposureState.PUBLIC, metadata, endpoints)
        if not undecided and private:
            return Outcome(collection, None, metadata, endpoints)
        for owner, gap in undecided:
            self._record(collection.owner if gap is collection.gap else owner, gap)
        if not undecided:
            self._record(collection.owner, collection.gap or (UNDECIDED, NO_POLICY))
        return Outcome(collection, ExposureState.UNKNOWN, metadata, endpoints)

    def _access(self, outcome: Outcome, used: set[int]) -> None:
        """Record the data access policies that name a collection."""
        hashed = []
        for index, policy in enumerate(self.access):
            entries = _entries(policy)
            listed = [
                _resources(entry) for entry in ([None] if entries is None else entries)
            ]
            if (
                None in listed
                or self._names(
                    [item for resources in listed for item in resources or []],
                    outcome.collection,
                    KINDS,
                )
                is not False
            ):
                hashed.append(policy.hashed)
                used.add(index)
        if hashed:
            outcome.metadata[ACCESS_HASH] = policies_hash(hashed)

    def evaluate(self) -> list[Outcome]:
        """What the policies say about each collection. The gaps to record
        are then in gaps, each as where, code and message."""
        network: set[int] = set()
        access: set[int] = set()
        outcomes = []
        for collection in self.collections:
            outcome = self._network(collection, network)
            self._access(outcome, access)
            outcomes.append(outcome)
        for policies, used in ((self.network, network), (self.access, access)):
            for index, policy in enumerate(policies):
                if index not in used:
                    self._record(policy.owner, (UNRESOLVED, NO_COLLECTION))
        for policy in self.access:
            if _entries(policy) is None:
                self._record(
                    policy.owner, policy.gap or (UNRESOLVED, ACCESS_NOT_WRITTEN)
                )
        return outcomes

    def _kinds(self, policy: Policy, entry: Any, collection: Collection) -> set:
        """Whether an entry of a data access policy reads or writes a
        collection."""
        if _resources(entry) is None:
            self._record(policy.owner, (UNRESOLVED, ACCESS_SHAPE))
            return set()
        kinds = set()
        for rule in entry["Rules"]:
            named = self._names(rule["Resource"], collection, KINDS)
            if named is None:
                self._record(
                    collection.owner if collection.gap else policy.owner,
                    collection.gap or (UNRESOLVED, ACCESS_RESOURCE),
                )
            if not named:
                continue
            permissions = rule.get("Permission")
            if not isinstance(permissions, list) or not all(
                isinstance(item, str) and "${" not in item for item in permissions
            ):
                self._record(policy.owner, (UNRESOLVED, ACCESS_SHAPE))
            kinds |= access_kinds({"Action": permissions}, SERVICE)
        return kinds

    def _principals(
        self,
        collection: Collection,
        nodes: dict[str, Node],
        principal: Callable[[Any], Resolved],
    ) -> Iterator[Edge]:
        """The relationships from those that the data access policies name."""
        for policy in self.access:
            for entry in _entries(policy) or []:
                kinds = self._kinds(policy, entry, collection)
                if not kinds:
                    continue
                named = entry.get("Principal")
                if not isinstance(named, list):
                    self._record(policy.owner, (UNRESOLVED, ACCESS_SHAPE))
                    continue
                for value in named:
                    who, node, problem = principal(value)
                    if problem:
                        self._record(
                            policy.owner,
                            (UNRESOLVED, f"Data access policy {problem}"),
                        )
                    if not who:
                        continue
                    if node is not None:
                        nodes.setdefault(who, node)
                    for kind in sorted(kinds, key=lambda item: item.value):
                        yield Edge(
                            from_node=who,
                            to_node=collection.node_id,
                            type=kind,
                            evidence=policy.evidence,
                            reason=REASONS[kind],
                        )

    def _memberships(
        self, outcome: Outcome, groups: Callable[[str], list[str] | None]
    ) -> Iterator[Edge]:
        """The security groups in front of a collection."""
        for policy, listed in outcome.endpoints:
            if listed is None:
                # Services alone are let in.
                continue
            for value in listed if isinstance(listed, list) else [None]:
                found = groups(value) if isinstance(value, str) else None
                if found is None:
                    self._record(policy.owner, (UNRESOLVED, ENDPOINT))
                for group in found or []:
                    yield membership_edge(
                        group, outcome.collection.node_id, policy.evidence
                    )

    def relate(
        self,
        nodes: dict[str, Node],
        principal: Callable[[Any], Resolved],
        groups: Callable[[str], list[str] | None],
    ) -> list[Edge]:
        """Relate the internet, the principals and the security groups to the
        collections that they reach.

        principal gives the node of a principal, and groups the security
        groups of a VPC endpoint, or None where the endpoint is not known.
        """
        edges: list[Edge] = []
        for outcome in self.evaluate():
            collection = outcome.collection
            edges.extend(self._principals(collection, nodes, principal))
            edges.extend(self._memberships(outcome, groups))
            nodes[collection.node_id].metadata.update(outcome.metadata)
            if outcome.state is not None:
                edges.append(
                    public_access_edge(
                        collection.node_id,
                        outcome.state,
                        PUBLIC_BASIS,
                        collection.evidence,
                        nodes,
                        UNRESOLVED_BASIS,
                        Admits.PRINCIPALS,
                    )
                )
        return edges
