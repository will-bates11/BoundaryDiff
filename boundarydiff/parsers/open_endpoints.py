"""Resources of which a scan reads only that they are open to everyone.

Each stays a coverage gap (see PARTIAL_TYPES in terraform_types). What it lets in otherwise, such as the callers of a
function URL that asks for authorization, is not evaluated.
"""

from typing import Any

from boundarydiff.model.boundary import (
    Edge,
    EdgeType,
    Evidence,
    Exposure,
    ExposureState,
    Node,
    NodeType,
)
from boundarydiff.parsers.rule_ranges import open_to_all
from boundarydiff.parsers.terraform_expansion import Values

CLUSTER = "aws_eks_cluster"
CLUSTER_BLOCK = "vpc_config"
CLUSTER_RANGES = "public_access_cidrs"
FUNCTION_URL = "aws_lambda_function_url"
DEFAULT_GROUP = "aws_default_security_group"
DEFAULT_GROUP_PREFIX = "boundary:default_security_group:"
BASES = {
    CLUSTER: "EKS cluster endpoint takes requests from every address",
    FUNCTION_URL: "Lambda function URL asks for no authorization",
}


def is_open(
    resource_type: str, resource: dict[str, Any], values: Values | None = None
) -> bool:
    """Whether a resource says that everyone reaches it."""

    def known(written: Any) -> Any:
        return values.of(written)[0] if values else written

    if resource_type == FUNCTION_URL:
        return known(resource.get("authorization_type")) == "NONE"
    blocks = resource.get(CLUSTER_BLOCK)
    block = blocks[0] if isinstance(blocks, list) and blocks else blocks
    if not isinstance(block, dict):
        return False
    # The provider makes the endpoint public, and open to every address, where
    # the configuration does not say otherwise.
    public = known(block.get("endpoint_public_access"))
    if public is not None and public is not True:
        return False
    listed = block.get(CLUSTER_RANGES)
    return listed is None or listed == [] or open_to_all(listed, values)


def open_edge(
    resource_type: str,
    label: str,
    name: str,
    evidence: list[Evidence],
    nodes_by_id: dict[str, Node],
) -> Edge:
    node_id = f"endpoint:{resource_type}:{label}"
    nodes_by_id[node_id] = Node(node_id, NodeType.ENDPOINT, name, {}, list(evidence))
    nodes_by_id.setdefault(
        "endpoint:public", Node("endpoint:public", NodeType.ENDPOINT, "public", {})
    )
    basis = BASES[resource_type]
    return Edge(
        from_node="endpoint:public",
        to_node=node_id,
        type=EdgeType.CROSSES_BOUNDARY,
        evidence=evidence,
        reason=basis,
        exposure=Exposure(ExposureState.PUBLIC, basis),
    )
