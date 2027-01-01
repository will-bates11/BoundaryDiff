"""Read IAM policy documents from Terraform source and classify what they grant."""

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from boundarydiff.parsers.plain import plain
from boundarydiff.parsers.web_identity import lets_every_subject_in, matches

HEREDOC = re.compile(r"<<[-~]?(\w+)\n(.*)\n[ \t]*\1[ \t]*", re.S)
DATA_REFERENCE = re.compile(r"\$\{data\.aws_iam_policy_document\.([\w-]+)\.json\}")
# A file below the directory of its reference, or above it. A way back out of
# a directory of the path is not followed, because that one can be a link.
POLICY_FILE = re.compile(
    r"\$\{\s*file\(\s*\"\$\{path\.module\}/"
    r"((?:\.{1,2}/)*(?:(?!\.{1,2}/)[^/\"$%\\]+/)*(?!\.{1,2}\")[^/\"$%\\]+)\"\s*\)\s*\}"
)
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
# Common AWS managed policies that carry no flag and reach no bucket or table,
# each read from the same reference.
MANAGED_WITHOUT_FLAG = frozenset(
    {
        "AWSLambdaBasicExecutionRole",
        "AWSLambdaKinesisExecutionRole",
        "AWSLambdaSQSQueueExecutionRole",
        "AWSLambdaVPCAccessExecutionRole",
        "AWSXRayDaemonWriteAccess",
        "AmazonAPIGatewayPushToCloudWatchLogs",
        "AmazonEBSCSIDriverPolicy",
        "AmazonEC2ContainerRegistryPullOnly",
        "AmazonEC2ContainerRegistryReadOnly",
        "AmazonECSTaskExecutionRolePolicy",
        "AmazonEKSClusterPolicy",
        "AmazonEKSVPCResourceController",
        "AmazonEKSWorkerNodeMinimalPolicy",
        "AmazonEKSWorkerNodePolicy",
        "AmazonEKS_CNI_Policy",
        "AmazonRDSEnhancedMonitoringRole",
        "AmazonRoute53ReadOnlyAccess",
        "AmazonSSMManagedInstanceCore",
        "CloudWatchAgentServerPolicy",
        "ViewOnlyAccess",
    }
)
MANAGED_NAMES = MANAGED_WITHOUT_FLAG | {
    path.rpartition("/")[2] for path in MANAGED_ACCESS
}
# What stands before the name of a policy of the account that is named like
# one of AWS that is known here, in the ID of its node.
CUSTOMER = "customer:"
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


# What an action is about, as the service and the start of the last part of
# its ARN.
ROLE = ("iam", "role/")
USER = ("iam", "user/")
GROUP = ("iam", "group/")
POLICY = ("iam", "policy/")
INSTANCE = ("ec2", "instance/")
FUNCTION = ("lambda", "function:")
SECRET = ("secretsmanager", "secret:")
# The actions that lead to more than they say when they are allowed on every
# resource of the kind, by the flag that they carry. The README lists them.
# iam_escalation is for those that let a principal give itself, or an
# identity that it can use, more than it was granted.
FLAGGED_ACTIONS: dict[str, dict[tuple[str, str], tuple[str, ...]]] = {
    "iam_escalation": {
        ROLE: (
            "iam:attachrolepolicy",
            "iam:deleterolepermissionsboundary",
            "iam:deleterolepolicy",
            "iam:detachrolepolicy",
            "iam:passrole",
            "iam:putrolepermissionsboundary",
            "iam:putrolepolicy",
            "iam:updateassumerolepolicy",
        ),
        POLICY: ("iam:createpolicyversion", "iam:setdefaultpolicyversion"),
        GROUP: ("iam:addusertogroup", "iam:attachgrouppolicy", "iam:putgrouppolicy"),
        USER: (
            "iam:attachuserpolicy",
            "iam:createaccesskey",
            "iam:createloginprofile",
            "iam:deleteuserpermissionsboundary",
            "iam:deleteuserpolicy",
            "iam:detachuserpolicy",
            "iam:putuserpermissionsboundary",
            "iam:putuserpolicy",
            "iam:updateloginprofile",
        ),
    },
    "iam_secrets": {
        SECRET: ("secretsmanager:batchgetsecretvalue", "secretsmanager:getsecretvalue"),
    },
    "iam_exec": {
        INSTANCE: ("ssm:sendcommand", "ssm:startsession"),
        ("ecs", "task/"): ("ecs:executecommand",),
        FUNCTION: ("lambda:updatefunctioncode", "lambda:updatefunctionconfiguration"),
    },
}
FLAG_OF = {
    action: (flag, kind)
    for flag, kinds in FLAGGED_ACTIONS.items()
    for kind, actions in kinds.items()
    for action in actions
}


def managed_policy_privileges(arn: str) -> list[str]:
    """Privilege flags of an AWS managed policy that an ARN names literally."""
    arn = arn.strip()
    if AWS_MANAGED_ADMIN.fullmatch(arn):
        return ["aws_managed_admin"]
    named = MANAGED_ARN.fullmatch(arn)
    actions = MANAGED_ACCESS.get(named.group(1), ()) if named else ()
    if AWS_MANAGED_SERVICE_WILDCARD.fullmatch(arn) or any(
        service in SENSITIVE_SERVICES and name == "*"
        for service, _, name in (action.partition(":") for action in actions)
    ):
        return ["service_wildcard"]
    return []


def named_policy_metadata(arn: str) -> dict[str, Any]:
    """What is known of a policy that the input only names."""
    if privileges := managed_policy_privileges(arn):
        return {"privileges": privileges}
    named = MANAGED_ARN.fullmatch(arn.strip())
    if named and named.group(1).rpartition("/")[2] in MANAGED_NAMES:
        return {}
    return {"policy_not_in_scan": True}


def own_policy_name(name: str) -> str:
    """The name in the node ID of a policy that is not one of AWS.

    An account can have a policy with the name of one that AWS manages. One
    node for both would show the flags of either for the other, and would not
    show that a role changes from one to the other.
    """
    known = name in MANAGED_NAMES or managed_policy_privileges(
        f"arn:aws:iam::aws:policy/{name}"
    )
    return f"{CUSTOMER}{name}" if known else name


def literal_policy_name(value: str, name: str) -> str:
    """The name in the node ID of a policy that a value names by its name or
    ARN. A bare name does not say whose policy it is."""
    if ":policy/" not in value or MANAGED_ARN.fullmatch(value.strip()):
        return name
    return own_policy_name(name)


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


def _no_json(text: str) -> Any:
    return None


@dataclass
class PolicySources:
    """What an argument that holds a policy can refer to.

    parse_object reads the object of a jsonencode call, and read_file the JSON
    of a file by its path from the directory of the reference. Without them,
    as in a plan, only a document that is written out is read.
    """

    parse_object: Callable[[str], Any] = _no_json
    read_file: Callable[[str], Any] = _no_json
    # The name of each policy document data source -> its document.
    named: dict[str, dict | None] = field(default_factory=dict)


def read_policy_document(
    value: Any,
    sources: PolicySources,
) -> dict | None:
    """The policy document a Terraform argument declares.

    Returns None when the document is not written out in the scanned source,
    for example a variable, a module output, or a templated file, or when it
    is in a file that the scan does not read.
    """
    document = read_document(value, sources)
    return document if isinstance(document, dict) else None


def read_document(
    value: Any,
    sources: PolicySources,
) -> Any:
    """What a Terraform argument that holds JSON declares, of any shape."""
    if not isinstance(value, str):
        return None
    # A file checked out with CRLF line endings keeps them inside a heredoc.
    text = value.replace("\r\n", "\n").strip()
    if heredoc := HEREDOC.fullmatch(text):
        text = heredoc.group(2)
    if reference := DATA_REFERENCE.fullmatch(text):
        return sources.named.get(reference.group(1))
    if file := POLICY_FILE.fullmatch(text):
        return sources.read_file(file.group(1))
    if encoded := JSONENCODE.fullmatch(text):
        return sources.parse_object(encoded.group(1))
    try:
        return json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return None


# In place of an expression in a value: one that can hold any text, and one
# that names a resource or a part of it.
OPEN = "\x01"
NAMED = "\x02"
EXPRESSION = re.compile(r"([$%]?)\{([^{}]*)\}")
RESOURCE_ATTRIBUTE = re.compile(
    r"\s*(?:data\.)?aws_\w+\.[\w-]+(?:\[[^\[\]]*\])?\.\w+\s*"
)
# What an input of the configuration, a child module, or a written wildcard
# can bring into an expression.
CAN_BE_ANY = re.compile(r"\b(?:var|local|module|each)\.|\"[*?]+\"")
# Expressions within each other. A value with more is not worked out.
MAX_NESTING = 50
# A name, an account or a region that no pattern states.
UNSTATED = "\x00"


def _marked(text: str) -> str:
    """The text with a mark in place of each expression."""

    def mark(found: re.Match) -> str:
        sign, inner = found.groups()
        if not sign:
            # An object inside of an expression.
            return inner
        if RESOURCE_ATTRIBUTE.fullmatch(inner):
            return NAMED
        return OPEN if OPEN in inner or CAN_BE_ANY.search(inner) else NAMED

    for _ in range(MAX_NESTING):
        previous, text = text, EXPRESSION.sub(mark, text)
        if previous == text:
            return text
    return OPEN


def _any_text(pattern: str) -> bool:
    return "*" in pattern and set(pattern) <= {"*", "?"}


def _every(kind: tuple[str, str]) -> Callable[[str], bool]:
    """Whether a resource covers every one of a kind in the account that it
    names, and in the region."""
    service, start = kind

    def covers(pattern: str) -> bool:
        parts = pattern.split(":", 5)

        def named(place: int, default: str) -> str:
            part = parts[place] if len(parts) > place else "*"
            return default if set(part) & {"*", "?"} else part

        return matches(
            pattern,
            f"arn:{named(1, 'aws')}:{service}:{named(3, UNSTATED)}"
            f":{named(4, UNSTATED)}:{start}{UNSTATED}",
        )

    return covers


def _flagged(names: set[str]) -> set[tuple[str, tuple[str, str]]]:
    """The flags that hang on the resource of some actions, each with the
    kind of resource that it is about."""
    found = {FLAG_OF[name] for name in names if name in FLAG_OF}
    for name in names:
        if "*" in name or "?" in name:
            found.update(
                kind for action, kind in FLAG_OF.items() if matches(name, action)
            )
    return found


def _everything_of(service: str) -> Callable[[str], bool]:
    def covers(pattern: str) -> bool:
        parts = pattern.split(":", 5)
        return _any_text(pattern) or (
            len(parts) == 6 and parts[2] == service and _any_text(parts[5])
        )

    return covers


def _reaches_every(
    statement: dict,
    stated: Callable[[Any], list],
    covers: Callable[[str], bool],
    leaves_none: Callable[[str], bool],
) -> bool | None:
    """Whether a statement is about every resource that a flag is about.

    None where a resource can turn out to be a wildcard. A list of the
    resources that are left out leaves in nearly everything, unless it holds
    everything itself.
    """
    if "NotResource" in statement:
        return not any(
            leaves_none(_marked(resource))
            for resource in _values(statement["NotResource"])
            if isinstance(resource, str)
        )
    resources = [
        _marked(resource)
        for value in _values(statement.get("Resource"))
        for resource in stated(value)
        if isinstance(resource, str)
    ]
    if any(map(covers, resources)):
        return True
    # An expression within an ARN is taken to stand for a name.
    if any(_any_text(resource.replace(OPEN, "*")) for resource in resources):
        return None
    return False


def _principals(statement: dict, kind: str = "") -> list:
    """The principals of a statement, of one type or of any."""
    named = statement.get("Principal")
    if not isinstance(named, dict):
        return _values(named)
    return [
        item
        for group, names in named.items()
        if kind in ("", group)
        for item in _values(names)
    ]


ASSUME_ROLE = "sts:assumerole"
TRUST_REASON = "IAM trust policy names the role"


def assuming_principals(document: Any) -> list:
    """The AWS principals that a trust policy lets assume the role."""
    statements = document.get("Statement") if isinstance(document, dict) else None
    found: list = []
    for statement in _values(statements):
        if not isinstance(statement, dict) or statement.get("Effect") == "Deny":
            continue
        if "NotAction" in statement or any(
            isinstance(action, str) and matches(action.lower(), ASSUME_ROLE)
            for action in _values(statement.get("Action"))
        ):
            found.extend(_principals(statement, "AWS"))
    return found


def _nothing(value: Any) -> bool:
    return False


def policy_privileges(
    document: dict,
    stated: Callable[[Any], list] = _values,
    is_role: Callable[[Any], bool] = _nothing,
) -> tuple[list[str], bool]:
    """Classify the Allow statements of a policy document.

    Returns the privilege flags and whether every value that decides them was
    known. A referenced action or principal could be a wildcard, and so could
    the resource of an action that is flagged on every resource, so the
    caller reports such a document as unevaluated. stated gives what a
    resource is known to stand for, and is_role says whether a principal is a
    role of the scan, which is no wildcard.
    """
    flags: set[str] = set()
    # Flags that hang on a resource that is not known.
    undecided: set[str] = set()
    evaluated = True
    for statement in _values(document.get("Statement")):
        if not isinstance(statement, dict):
            evaluated = False
            continue
        effect = statement.get("Effect", "Allow")
        if effect == "Deny":
            continue
        actions = _values(statement.get("Action"))
        principals = _principals(statement)
        unnamed = [item for item in principals if not is_role(item)]
        if not all(map(_literal, [effect, *actions, *unnamed])):
            evaluated = False
        names = {action.lower() for action in actions if isinstance(action, str)}
        # Allow with NotAction grants every action except the listed ones.
        everything = {name for name in names if _any_text(name.replace(":", ""))}
        if everything or "NotAction" in statement:
            flags.add("all_actions")
        at_stake = []
        whole = set()
        for name in names:
            service, _, action = name.partition(":")
            if service in SENSITIVE_SERVICES and _any_text(action):
                whole.add(name)
                at_stake.append(
                    ("service_wildcard", _any_text, _everything_of(service))
                )
        # A flag for everything, or for all of a service, says more.
        for flag, kind in sorted(_flagged(names - everything - whole)):
            at_stake.append((flag, _every(kind), _every(kind)))
        for flag, covers, leaves_none in at_stake:
            reaches = _reaches_every(statement, stated, covers, leaves_none)
            if reaches:
                flags.add(flag)
            elif reaches is None:
                undecided.add(flag)
        # A condition can restrict a wildcard principal, for example to one
        # organization, and is not evaluated here.
        if "*" in principals and not statement.get("Condition"):
            flags.add("wildcard_principal")
        if lets_every_subject_in(statement):
            flags.add("wildcard_subject")
    return sorted(flags), evaluated and undecided <= flags


def policy_metadata(
    value: Any,
    sources: PolicySources,
    stated: Callable[[Any], list] = _values,
    is_role: Callable[[Any], bool] = _nothing,
) -> tuple[dict[str, Any], bool]:
    """Node metadata for a policy argument, and whether it was evaluated."""
    if value is None:
        return {}, True
    document = read_policy_document(value, sources)
    hashed = value
    if isinstance(value, str):
        referred = DATA_REFERENCE.fullmatch(value.strip()) or POLICY_FILE.fullmatch(
            value.strip()
        )
        if referred and document is not None:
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
    privileges, evaluated = policy_privileges(document, stated, is_role)
    if privileges:
        metadata["privileges"] = privileges
    return metadata, evaluated and recorded
