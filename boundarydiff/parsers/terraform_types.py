"""Which Terraform resource types are evaluated, and which others matter.

A resource of a type outside the evaluated set contributes nothing to the
graph. Reporting every such resource as a coverage gap would make nearly
every repository incomplete, so a gap is recorded only for types that can
grant access or expose an endpoint. The rest are counted.
"""

from collections.abc import Mapping
from typing import Any

from boundarydiff.parsers.collection_access import COLLECTION_TYPES
from boundarydiff.parsers.datastore_fronts import PROXY_TARGET
from boundarydiff.parsers.domain_access import POLICY_TYPES
from boundarydiff.parsers.iam_datastores import GRANTED_TYPES
from boundarydiff.parsers.resource_policy import ACCESS_TYPES
from boundarydiff.parsers.terraform_datastores import DATASTORE_TYPES

SOURCE_TYPES = frozenset(
    {
        *ACCESS_TYPES,
        *COLLECTION_TYPES,
        *DATASTORE_TYPES,
        *GRANTED_TYPES,
        *POLICY_TYPES,
        PROXY_TARGET,
        "aws_alb",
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
        "aws_lb",
        "aws_security_group",
        "aws_security_group_rule",
        "aws_vpc_security_group_egress_rule",
        "aws_vpc_security_group_ingress_rule",
    }
)
# A plan scan reads the same types.
PLAN_TYPES = SOURCE_TYPES

AWS_ACCESS_TYPES = frozenset(
    {
        # Network access rules.
        "aws_default_network_acl",
        "aws_default_security_group",
        "aws_network_interface_sg_attachment",
        # Endpoints that can be reachable from the internet.
        "aws_cloudfront_distribution",
        "aws_eks_cluster",
        "aws_elb",
        "aws_lambda_function_url",
        "aws_lb_listener",
        "aws_lb_listener_rule",
        # Grants on a resource.
        "aws_backup_vault_policy",
        "aws_cloudwatch_event_permission",
        "aws_ecr_registry_policy",
        "aws_ecr_repository_policy",
        "aws_eks_access_entry",
        "aws_eks_access_policy_association",
        "aws_efs_file_system_policy",
        "aws_glue_resource_policy",
        "aws_kms_grant",
        "aws_kms_key_policy",
        "aws_lakeformation_permissions",
        "aws_lambda_layer_version_permission",
        "aws_lambda_permission",
        "aws_ram_principal_association",
        "aws_s3_access_point",
        "aws_s3control_access_point_policy",
        "aws_secretsmanager_secret_policy",
        "aws_sns_topic_policy",
        "aws_sqs_queue_policy",
        # Grants on an account, and what limits them.
        "aws_cognito_identity_pool_roles_attachment",
        "aws_organizations_policy_attachment",
        "aws_ssoadmin_account_assignment",
        "aws_ssoadmin_customer_managed_policy_attachment",
        "aws_ssoadmin_managed_policy_attachment",
        "aws_ssoadmin_permission_set_inline_policy",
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
OTHER_ACCESS_TYPES = frozenset(
    {
        "azurerm_role_definition",
        "google_bigquery_dataset_access",
        "google_service_account_key",
    }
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
    if resource_type in OTHER_ACCESS_TYPES:
        return True
    words = set(resource_type.split("_")[1:])
    return bool(words & ACCESS_WORDS) or any(
        phrase in resource_type for phrase in ACCESS_PHRASES
    )


# The arguments in which a resource writes who may use it.
POLICY_ARGUMENTS = ("access_policy", "policy")
# Their policy says which images to delete, and not who may use them.
OTHER_POLICY_TYPES = frozenset({"aws_ecr_lifecycle_policy"})
# Types of which a scan reads what is open to the internet.
PARTIAL_TYPES = frozenset(
    {"aws_default_security_group", "aws_eks_cluster", "aws_lambda_function_url"}
)


def writes_policy(resource_type: str, arguments: Mapping[str, Any]) -> bool:
    """Whether a resource of an unevaluated type writes an access policy.

    arguments holds what the configuration writes, or the planned values. An
    empty policy is none.
    """
    return resource_type not in OTHER_POLICY_TYPES and any(
        arguments.get(name) for name in POLICY_ARGUMENTS
    )


def unevaluated(resource_type: str, has_policy: bool) -> str | None:
    """What a coverage gap says of a resource of a type that is not evaluated,
    or None where the resource is no gap."""
    if resource_type in PARTIAL_TYPES:
        return (
            "This resource type can grant access or expose an endpoint and is "
            "evaluated only in part"
        )
    if access_relevant(resource_type):
        return (
            "This resource type can grant access or expose an endpoint and is "
            "not evaluated"
        )
    if has_policy:
        return "This resource writes an access policy, and its type is not evaluated"
    return None
