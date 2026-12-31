"""Which Terraform resource types are evaluated, and which others matter.

A resource of a type outside the evaluated set contributes nothing to the
graph. Reporting every such resource as a coverage gap would make nearly
every repository incomplete, so a gap is recorded only for types that can
grant access or expose an endpoint. The rest are counted.
"""

from boundarydiff.parsers.domain_access import POLICY_TYPES
from boundarydiff.parsers.iam_datastores import GRANTED_TYPES
from boundarydiff.parsers.terraform_datastores import DATASTORE_TYPES

SOURCE_TYPES = frozenset(
    {
        *DATASTORE_TYPES,
        *GRANTED_TYPES,
        *POLICY_TYPES,
        "aws_alb",
        "aws_ecs_task_definition",
        "aws_eks_pod_identity_association",
        "aws_iam_instance_profile",
        "aws_iam_policy",
        "aws_iam_role",
        "aws_iam_role_policy",
        "aws_iam_role_policy_attachment",
        "aws_instance",
        "aws_lambda_function",
        "aws_lb",
        "aws_security_group",
        "aws_security_group_rule",
    }
)
# A plan scan reads every type of a source scan, and the rule resources that
# a source scan cannot relate to a security group.
PLAN_TYPES = frozenset(
    {
        *SOURCE_TYPES,
        "aws_vpc_security_group_egress_rule",
        "aws_vpc_security_group_ingress_rule",
    }
)

AWS_ACCESS_TYPES = frozenset(
    {
        # Network access rules.
        "aws_default_network_acl",
        "aws_default_security_group",
        # Endpoints that can be reachable from the internet.
        "aws_cloudfront_distribution",
        "aws_eks_cluster",
        "aws_elb",
        "aws_lambda_function_url",
        # Its network policy decides whether it is on the internet.
        "aws_opensearchserverless_collection",
        # Grants on a resource.
        "aws_ecr_repository_policy",
        "aws_eks_access_entry",
        "aws_eks_access_policy_association",
        "aws_kms_grant",
        "aws_kms_key_policy",
        "aws_lambda_permission",
        "aws_opensearchserverless_access_policy",
        "aws_opensearchserverless_security_policy",
        "aws_s3_account_public_access_block",
        "aws_s3_bucket_acl",
        "aws_s3_bucket_policy",
        "aws_s3_bucket_public_access_block",
        "aws_secretsmanager_secret_policy",
        "aws_sns_topic_policy",
        "aws_sqs_queue_policy",
        # Workloads that carry an identity or security groups.
        "aws_eks_node_group",
        "aws_launch_configuration",
        "aws_launch_template",
    }
)
AWS_ACCESS_PREFIXES = (
    "aws_api_gateway_",
    "aws_apigatewayv2_",
    "aws_iam_",
    "aws_network_acl",
    "aws_networkfirewall_",
)

# These providers declare workloads and their access rules.
WORKLOAD_PROVIDER_PREFIXES = ("helm_", "kubectl_", "kubernetes_")
# No type of another provider is evaluated, so its types are matched by the
# words that providers use for access rules, grants, and endpoints.
ACCESS_WORDS = frozenset(
    {"acl", "firewall", "gateway", "iam", "ingress", "lb", "loadbalancer", "rbac"}
)
ACCESS_PHRASES = (
    "access_policy",
    "forwarding_rule",
    "load_balancer",
    "network_policy",
    "public_access",
    "public_ip",
    "role_assignment",
    "role_binding",
    "security_group",
    "security_rule",
)


def access_relevant(resource_type: str) -> bool:
    """Whether an unevaluated resource type can grant access or expose one."""
    if resource_type.startswith("aws_"):
        return resource_type in AWS_ACCESS_TYPES or resource_type.startswith(
            AWS_ACCESS_PREFIXES
        )
    if resource_type.startswith(WORKLOAD_PROVIDER_PREFIXES):
        return True
    words = set(resource_type.split("_")[1:])
    return bool(words & ACCESS_WORDS) or any(
        phrase in resource_type for phrase in ACCESS_PHRASES
    )
