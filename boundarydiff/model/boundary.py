from dataclasses import dataclass, field
from enum import Enum
from typing import Any, List, Optional, Tuple

from boundarydiff.model.coverage import ScanCoverage
from boundarydiff.model.generator import Generator


class NodeType(Enum):
    WORKLOAD = "workload"
    DATASTORE = "datastore"
    IDENTITY = "identity"
    BOUNDARY = "boundary"
    ENDPOINT = "endpoint"


class EdgeType(Enum):
    CALLS = "calls"
    READS = "reads"
    WRITES = "writes"
    ASSUMES_IDENTITY = "assumes_identity"
    CROSSES_BOUNDARY = "crosses_boundary"


class ExposureState(str, Enum):
    PUBLIC = "public"
    PRIVATE = "private"
    UNKNOWN = "unknown"


class NetworkRule(str, Enum):
    """The direction of the network rule that a relationship comes from."""

    INGRESS = "ingress"
    EGRESS = "egress"


class Admits(str, Enum):
    """Who the access policy of an endpoint on the internet lets in."""

    # Every request, signed or not.
    ANYONE = "anyone"
    # Every request from the addresses that the policy lists.
    ADDRESSES = "addresses"
    # Requests that an IAM principal signs.
    PRINCIPALS = "principals"


@dataclass(frozen=True)
class Exposure:
    state: ExposureState
    basis: str


# The port of a relationship that lets every protocol and port through.
ALL_TRAFFIC = "ALL"


@dataclass(frozen=True)
class Traffic:
    """What a security group rule or a Service lets through."""

    # Such as TCP 443 or TCP 0-1023, a protocol alone for all of it, or
    # ALL_TRAFFIC. Never empty.
    ports: Tuple[str, ...]
    # The address ranges at the end that is outside, where that end is
    # addresses.
    ranges: Tuple[str, ...] = ()


@dataclass
class Evidence:
    file: str
    line_range: Optional[str] = None
    resource_name: str = ""


@dataclass
class Node:
    id: str
    type: NodeType
    name: str
    metadata: dict = None
    evidence: List[Evidence] = field(default_factory=list, compare=False)


# The reason of the relationship from a Service to what it sends traffic to.
# It holds nothing of the scanned input, so a comparison can rely on it.
SERVICE_BACKEND = "Service sends its traffic here"


@dataclass
class Edge:
    from_node: str
    to_node: str
    type: EdgeType
    evidence: List[Evidence]
    from_boundary: Optional[str] = None
    to_boundary: Optional[str] = None
    reason: Optional[str] = None
    exposure: Optional[Exposure] = None
    # Set for a relationship that an Ingress rule, a Gateway API route, a
    # NetworkPolicy rule, or a security group rule declares. Risk scoring
    # reads this and not the reason, which holds names from the scanned
    # input. It follows from what the reason describes, so it is not part of
    # what identifies a relationship in a comparison.
    network_rule: Optional[NetworkRule] = None
    # Set for a relationship with public exposure whose target has an access
    # policy that the scan evaluated. The reason says the same in words, so
    # this is not part of what identifies a relationship either.
    admits: Optional[Admits] = None
    # What a request has to meet besides, such as signing in, as texts in
    # order. Each one more lets fewer requests through, so a relationship
    # that only gains some is no wider than it was.
    restrictions: Tuple[str, ...] = ()
    # The ports and the ranges, where the scanned input says each of them. The
    # reason and the exposure say the same in words, so this is not part of
    # what identifies a relationship.
    traffic: Optional[Traffic] = None


@dataclass(frozen=True, order=True)
class Moved:
    """A node of a resource that had another address before."""

    from_node: str
    to_node: str
    from_address: str
    to_address: str


@dataclass
class BoundaryGraph:
    nodes: List[Node]
    edges: List[Edge]
    version: str = "1.0"
    coverage: ScanCoverage | None = None
    # What wrote the graph. None for a graph that was read from an artifact
    # without a record, and for one that no scan command built.
    generator: Generator | None = None
    # The relationships that pods would have to their service account if they
    # mounted its token. They are not part of the graph: they tell which pods
    # have an identity that the cloud gives the account by other means.
    unmounted: List[Edge] = field(default_factory=list, compare=False)
    # Who the Google and Azure identities of a Terraform scan let in. Not part
    # of the graph either: it is compared with the annotations of a cluster.
    bindings: List[Any] = field(default_factory=list, compare=False)
    # What the files say of the former address of a resource.
    moved: List[Moved] = field(default_factory=list)
