from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional

from boundarydiff.model.coverage import ScanCoverage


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


@dataclass(frozen=True)
class Exposure:
    state: ExposureState
    basis: str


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


@dataclass
class BoundaryGraph:
    nodes: List[Node]
    edges: List[Edge]
    version: str = "1.0"
    coverage: ScanCoverage | None = None
