"""Read IAM policy documents from Terraform source and classify what they grant."""

import hashlib
import json
import re
from collections.abc import Callable
from typing import Any

from boundarydiff.parsers.plain import plain
from boundarydiff.parsers.web_identity import lets_every_subject_in

HEREDOC = re.compile(r"<<[-~]?(\w+)\n(.*)\n[ \t]*\1[ \t]*", re.S)
DATA_REFERENCE = re.compile(r"\$\{data\.aws_iam_policy_document\.([\w-]+)\.json\}")
JSONENCODE = re.compile(r"\$\{jsonencode\((.*)\)\}", re.S)
# The partition is often interpolated from a data source.
AWS_MANAGED = r"arn:(?:aws[\w-]*|\$\{[^{}]*\}):iam::aws:policy/"
MANAGED_ARN = re.compile(AWS_MANAGED + r"([\w+=,.@/-]+)")
AWS_MANAGED_ADMIN = re.compile(
    AWS_MANAGED + r"(?:job-function/)?"
    r"(AdministratorAccess|PowerUserAccess|IAMFullAccess)"
)
# AWS managed policies with a statement that allows every action of a service
# in SENSITIVE_SERVICES on every resource, without a condition. Their
# documents are not in the scanned source, so each was read from the AWS
# managed policy reference. AWS adds and renames managed policies, and one
# that is not listed carries no flag.
AWS_MANAGED_SERVICE_WILDCARD = re.compile(
    AWS_MANAGED + r"(AmazonS3FullAccess|AmazonEC2FullAccess"
    r"|AmazonDynamoDBFullAccess|AmazonDynamoDBFullAccess_v2|AmazonRDSFullAccess"
    r"|AWSLambda_FullAccess|AWSLambdaFullAccess|SecretsManagerReadWrite"
    r"|AmazonSSMFullAccess|AmazonECS_FullAccess|AWSCloudFormationFullAccess"
    r"|AWSOrganizationsFullAccess)"
)
# What the common AWS managed policies allow on S3 and DynamoDB, by the path and
# the name in the ARN. Each has a statement without a condition for these
# actions on every bucket or table, read from the same reference. The actions
# are shortened to what tells reading from writing. A policy that reads names
# and configurations alone, such as ViewOnlyAccess, or that reaches only
# buckets of a certain name is not listed.
MANAGED_ACCESS: dict[str, tuple[str, ...]] = {
    "AWSBackupServiceRolePolicyForS3Backup": (
        "s3:GetObject",
        "s3:PutBucketNotification",
    ),
    "AdministratorAccess": ("*",),
    "AmazonDynamoDBFullAccess": ("dynamodb:*",),
    "AmazonDynamoDBFullAccess_v2": ("dynamodb:*",),
    "AmazonDynamoDBReadOnlyAccess": ("dynamodb:GetItem", "dynamodb:Scan"),
    "AmazonS3FullAccess": ("s3:*",),
    "AmazonS3ReadOnlyAccess": ("s3:Get*", "s3:List*"),
    # Everything but IAM, Organizations and account management.
    "PowerUserAccess": (
        "cassandra:*",
        "dsql:*",
        "dynamodb:*",
        "s3:*",
        "s3express:*",
        "s3tables:*",
        "s3vectors:*",
        "timestream:*",
    ),
    "ReadOnlyAccess": ("dynamodb:Get*", "dynamodb:Scan", "s3:Get*", "s3:List*"),
    "job-function/DataScientist": ("dynamodb:*", "s3:Get*", "s3:PutObject"),
    "job-function/DatabaseAdministrator": ("dynamodb:*", "s3:Get*", "s3:PutObject*"),
    "service-role/AmazonEC2RoleforSSM": ("s3:GetObject", "s3:PutObject"),
    "service-role/AmazonElasticMapReduceforEC2Role": ("dynamodb:*", "s3:*"),
}
# Data source arguments that merge other documents into this one.
MERGED_DOCUMENT_ARGUMENTS = (
    "source_policy_documents",
    "override_policy_documents",
    "source_json",
    "override_json",
    "dynamic",
)
# Statement arguments of the data source and the elements they render as.
STATEMENT_ELEMENTS = {
    "sid": "Sid",
    "actions": "Action",
    "not_actions": "NotAction",
    "resources": "Resource",
    "not_resources": "NotResource",
    "condition": "Condition",
}
PRINCIPAL_ELEMENTS = {"principals": "Principal", "not_principals": "NotPrincipal"}
# Services whose every action on every resource reads or changes data, keys
# or secrets, runs code, or hands out credentials. Kept short on purpose, so
# that a wildcard for a service such as logs stays unflagged. iam is not
# listed, because iam:* has its own flag.
SENSITIVE_SERVICES = frozenset(
    {
        "cloudformation",
        "dynamodb",
        "ec2",
        "ecs",
        "eks",
        "kms",
        "lambda",
        "organizations",
        "rds",
        "s3",
        "secretsmanager",
        "ssm",
        "sts",
    }
)


def managed_policy_privileges(arn: str) -> list[str]:
    """Privilege flags of an AWS managed policy that an ARN names literally."""
    arn = arn.strip()
    if AWS_MANAGED_ADMIN.fullmatch(arn):
        return ["aws_managed_admin"]
    if AWS_MANAGED_SERVICE_WILDCARD.fullmatch(arn):
        return ["service_wildcard"]
    return []


def managed_policy_statements(arn: Any) -> list[dict] | None:
    """What a known AWS managed policy allows on buckets and tables.

    None for any other value, which says nothing about what it allows.
    """
    named = MANAGED_ARN.fullmatch(arn.strip()) if isinstance(arn, str) else None
    actions = MANAGED_ACCESS.get(named.group(1)) if named else None
    if actions is None:
        return None
    return [{"Effect": "Allow", "Action": list(actions), "Resource": "*"}]


def _values(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _literal(value: Any) -> bool:
    return not (isinstance(value, str) and "${" in value)


def _data_principals(blocks: Any) -> dict | str | None:
    """The principals blocks of a statement as a Principal element."""
    principals: dict[str, list] = {}
    for block in _values(blocks):
        if not isinstance(block, dict) or not isinstance(block.get("type"), str):
            return None
        principals.setdefault(block["type"], []).extend(
            _values(block.get("identifiers"))
        )
    # The provider renders this one as the bare star that means everyone.
    return "*" if principals == {"*": ["*"]} else principals


def data_policy_document(body: Any) -> dict | None:
    """Convert an aws_iam_policy_document data source to its JSON shape.

    Every argument of a statement is carried over, because the statements are
    recorded and compared: dropping one, such as not_resources, would make a
    statement look like a narrower grant than it is. An argument that is not
    known is kept under its own name, which no comparison reads as a grant.
    """
    if not isinstance(body, dict) or any(
        key in body for key in MERGED_DOCUMENT_ARGUMENTS
    ):
        return None
    statements = []
    for block in _values(body.get("statement")):
        if not isinstance(block, dict) or "dynamic" in block:
            return None
        statement = {"Effect": block.get("effect", "Allow")}
        for argument, value in block.items():
            if argument == "effect":
                continue
            if argument in PRINCIPAL_ELEMENTS:
                value = _data_principals(value)
                if value is None:
                    return None
            element = PRINCIPAL_ELEMENTS.get(argument) or STATEMENT_ELEMENTS.get(
                argument, argument
            )
            statement[element] = value
        statements.append(statement)
    return {"Statement": statements}


def unread_policies_hash(unread: dict[str, Any]) -> str:
    """A hash of the policies of an aws_iam_role that could not be read.

    A managed policy that does not resolve, or inline policies that are
    generated, add no relationship. The hash makes a change to any of them a
    change to the role, so that a role is not scored as narrowed while one of
    them widens it.
    """
    encoded = json.dumps(unread, sort_keys=True, ensure_ascii=True, default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def read_policy_document(
    value: Any,
    data_documents: dict[str, dict | None],
    parse_object: Callable[[str], Any],
) -> dict | None:
    """The policy document a Terraform argument declares.

    Returns None when the document is not written out in the scanned source,
    for example a variable, a module output, or a templated file.
    """
    document = read_document(value, data_documents, parse_object)
    return document if isinstance(document, dict) else None


def read_document(
    value: Any,
    data_documents: dict[str, dict | None],
    parse_object: Callable[[str], Any],
) -> Any:
    """What a Terraform argument that holds JSON declares, of any shape."""
    if not isinstance(value, str):
        return None
    # A file checked out with CRLF line endings keeps them inside a heredoc.
    text = value.replace("\r\n", "\n").strip()
    if heredoc := HEREDOC.fullmatch(text):
        text = heredoc.group(2)
    if reference := DATA_REFERENCE.fullmatch(text):
        return data_documents.get(reference.group(1))
    if encoded := JSONENCODE.fullmatch(text):
        return parse_object(encoded.group(1))
    try:
        return json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return None


def policy_privileges(document: dict) -> tuple[list[str], bool]:
    """Classify the Allow statements of a policy document.

    Returns the privilege flags and whether every value that decides them was
    a literal. A referenced action or principal could be a wildcard, so the
    caller reports such a document as unevaluated.
    """
    flags: set[str] = set()
    evaluated = True
    for statement in _values(document.get("Statement")):
        if not isinstance(statement, dict):
            evaluated = False
            continue
        effect = statement.get("Effect", "Allow")
        if effect == "Deny":
            continue
        actions = _values(statement.get("Action"))
        principal = statement.get("Principal")
        principals = (
            [item for group in principal.values() for item in _values(group)]
            if isinstance(principal, dict)
            else _values(principal)
        )
        if not all(map(_literal, [effect, *actions, *principals])):
            evaluated = False
        names = {action.lower() for action in actions if isinstance(action, str)}
        # Allow with NotAction grants every action except the listed ones.
        if names & {"*", "*:*"} or "NotAction" in statement:
            flags.add("all_actions")
        every_resource = "*" in _values(statement.get("Resource"))
        if names & {"iam:*", "iam:passrole"} and every_resource:
            flags.add("iam_escalation")
        if every_resource and any(
            name.endswith(":*") and name[:-2] in SENSITIVE_SERVICES for name in names
        ):
            flags.add("service_wildcard")
        # A condition can restrict a wildcard principal, for example to one
        # organization, and is not evaluated here.
        if "*" in principals and not statement.get("Condition"):
            flags.add("wildcard_principal")
        if lets_every_subject_in(statement):
            flags.add("wildcard_subject")
    return sorted(flags), evaluated


def policy_metadata(
    value: Any,
    data_documents: dict[str, dict | None],
    parse_object: Callable[[str], Any],
) -> tuple[dict[str, Any], bool]:
    """Node metadata for a policy argument, and whether it was evaluated."""
    if value is None:
        return {}, True
    document = read_policy_document(value, data_documents, parse_object)
    hashed = value
    if isinstance(value, str):
        if DATA_REFERENCE.fullmatch(value.strip()) and document is not None:
            # Hash the referenced document so that editing it is a change.
            hashed = document
        else:
            try:
                hashed = json.loads(value)
            except (json.JSONDecodeError, RecursionError):
                pass
    encoded = json.dumps(hashed, sort_keys=True, ensure_ascii=True, default=str)
    metadata: dict[str, Any] = {
        "policy_sha256": hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    }
    if document is None:
        return metadata, False
    recorded = True
    if "Statement" in document:
        try:
            # As written, references included. Whether two records can be
            # compared is decided when they are, in diff.iam_grants.
            metadata["policy_statements"] = plain(document["Statement"])
        except ValueError:
            # The privilege flags below are still read from the document.
            recorded = False
    privileges, evaluated = policy_privileges(document)
    if privileges:
        metadata["privileges"] = privileges
    return metadata, evaluated and recorded
