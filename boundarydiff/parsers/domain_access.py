"""The access policy of an OpenSearch or Elasticsearch domain.

A domain outside a VPC has its endpoint on the internet, and its access
policy decides who is let in. A statement that allows every principal lets
in requests that nobody signed. With a condition on the source address it
lets them in from those addresses. With one on a fixed organization, account,
VPC or the like it lets in only what that is. Any other statement names
principals, whose requests are signed, and a domain without a policy lets in only what
an identity policy of its account allows.

Fine-grained access control asks for a login on top of the policy, so a
domain that has it lets in nobody else, whatever the policy says. The login
of a user in the domain counts as a principal.

What a Deny takes away is not evaluated, so a domain can admit fewer than is
reported and never more than the statements that were read.
"""

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any, List, Tuple

from boundarydiff.model.boundary import Admits
from boundarydiff.parsers.iam_datastores import BRACED, PLANNED_REFERENCE, REFERENCE
from boundarydiff.parsers.terraform_datastores import (
    LOGIN_UNRESOLVED_BASIS,
    POLICY_UNRESOLVED_BASIS,
)

# The resource that holds the policy of a domain apart from it -> the type
# of the domain.
POLICY_TYPES = {
    "aws_elasticsearch_domain_policy": "aws_elasticsearch_domain",
    "aws_opensearch_domain_policy": "aws_opensearch_domain",
}
POLICY_ARGUMENT = "access_policies"
NAME_ARGUMENT = "domain_name"
# The node of a domain records this, so that a change to its policy that
# admits the same kind of requester is still a change.
HASH = "access_policy_sha256"
# The block of fine-grained access control and its two arguments. The second
# lets requests in without a login while a domain is moved to it.
LOGIN_BLOCK = "advanced_security_options"
LOGIN = (LOGIN_BLOCK, "enabled")
ANONYMOUS = (LOGIN_BLOCK, "anonymous_auth_enabled")

UNDECIDED = "terraform.datastore_public_access_unresolved"
UNMATCHED = "terraform.domain_policy_unresolved"
# What a message calls the policy, and what it says of one.
SUBJECT = "Domain access policy"
NOT_WRITTEN = "is not written out"
PRINCIPAL = "has a principal that is not written out"
CONDITION = "has a Condition that is not evaluated"
UNREADABLE = "has a statement that cannot be read"
NO_STATEMENT = "has no Statement"
LOGIN_NOT_KNOWN = (
    f"Domain {LOGIN_BLOCK} cannot be read, so whether the domain demands a "
    "login is not known"
)

# From the fewest that are let in to the most.
ORDER = (Admits.PRINCIPALS, Admits.ADDRESSES, Admits.ANYONE)
SERVICE = "es"
# The operators that ask a key for one of the values. With each the test fails
# where a request does not have the key. That is not so for one that ends in
# IfExists or for one that says what the value must not be.
EQUALS = frozenset(
    {"ArnEquals", "ArnLike", "StringEquals", "StringEqualsIgnoreCase", "StringLike"}
)
ACCOUNT_ID = re.compile(r"[0-9]{12}")
FIXED = re.compile(r"[^*?${}&]+")
# The access points of one account. The account has to be fixed and the name of
# the point does not, since the owner of the bucket trusts the account.
ACCESS_POINT = re.compile(r"arn:[\w-]+:s3:[\w-]+:([0-9]{12}):accesspoint/.+")
# The keys with which AWS does not call a policy for everyone public, as long
# as the values are fixed -> what a value has to be. The account of a request
# that nobody signed is the word anonymous.
LIMITING_KEYS = {
    "aws:principalaccount": ACCOUNT_ID,
    "aws:principalarn": FIXED,
    "aws:principalorgid": FIXED,
    "aws:sourceaccount": ACCOUNT_ID,
    "aws:sourcearn": FIXED,
    "aws:sourceowner": ACCOUNT_ID,
    "aws:sourcevpc": FIXED,
    "aws:sourcevpce": FIXED,
    "s3:dataaccesspointaccount": ACCOUNT_ID,
    "s3:dataaccesspointarn": ACCESS_POINT,
}
# What a reference can start with whose value Terraform decides and that can
# therefore be a star. A resource or a data source gives an ARN or an ID.
OPEN_VALUES = frozenset(
    {"count", "each", "local", "module", "path", "self", "terraform", "var"}
)

# What the documents of one domain say: where a gap is recorded, who is let
# in or None, and the gap code and message for None.
Result = Tuple[Any, Admits | None, str, str]


def values_of(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def is_star(value: Any) -> bool | None:
    """Whether a principal is the star. None where Terraform decides."""
    if not isinstance(value, str):
        return None
    if "${" not in value:
        return value == "*"
    text, previous = value, None
    while previous != text:
        previous, text = text, BRACED.sub("", text)
    if text.strip() not in ("", "*"):
        # Literal text beside what Terraform fills in, as in the ARN of an
        # account whose ID is a variable.
        return False
    reference = REFERENCE.fullmatch(value.strip())
    if reference and reference.group(1) not in OPEN_VALUES:
        return False
    if PLANNED_REFERENCE.fullmatch(value):
        # A planned resource inside a module.
        return False
    return None


def _is_whole_internet(blocks: list) -> bool:
    """Whether blocks cover every address of a family, alone or together."""
    for version in (4, 6):
        family = [block for block in blocks if block.version == version]
        if any(not block.prefixlen for block in ipaddress.collapse_addresses(family)):
            return True
    return False


def _addresses(condition: Any) -> list | None:
    """The blocks of a Condition on the source address alone, or None.

    The element as JSON holds it, or the one condition block of an
    aws_iam_policy_document data source.
    """
    if isinstance(condition, dict):
        if list(condition) != ["IpAddress"]:
            return None
        tests = condition["IpAddress"]
        if not isinstance(tests, dict) or len(tests) != 1:
            return None
        ((key, values),) = tests.items()
    elif (
        isinstance(condition, list)
        and len(condition) == 1
        and isinstance(condition[0], dict)
        and condition[0].get("test") == "IpAddress"
    ):
        key, values = condition[0].get("variable"), condition[0].get("values")
    else:
        return None
    if not isinstance(key, str) or key.lower() != "aws:sourceip":
        return None
    blocks = []
    for value in values_of(values):
        if not isinstance(value, str):
            return None
        try:
            blocks.append(ipaddress.ip_network(value.strip(), strict=False))
        except ValueError:
            return None
    return blocks or None


def _tests(condition: Any) -> list[tuple[Any, Any, list]]:
    """The operator, the key and the values of each test of a Condition.

    The element as JSON holds it, or the condition blocks of an
    aws_iam_policy_document data source.
    """
    if isinstance(condition, dict):
        return [
            (operator, key, values_of(values))
            for operator, tests in condition.items()
            if isinstance(tests, dict)
            for key, values in tests.items()
        ]
    found: dict[tuple[str, str], list] = {}
    for block in values_of(condition):
        if not isinstance(block, dict):
            continue
        # The provider writes blocks with one test and key as one test.
        named = str(block.get("test")), str(block.get("variable")).lower()
        found.setdefault(named, []).extend(values_of(block.get("values")))
    return [(operator, key, values) for (operator, key), values in found.items()]


def limits(condition: Any) -> list[tuple[str, str]]:
    """The fixed values that a Condition asks for, each with its key in lower
    case.

    Every test of a Condition has to hold, so one that names fixed values
    keeps out all others, whatever the rest of it says.
    """
    found = []
    for operator, key, values in _tests(condition):
        if operator not in EQUALS or not isinstance(key, str):
            continue
        shape = LIMITING_KEYS.get(key.lower())
        if shape and all(
            isinstance(value, str) and shape.fullmatch(value) for value in values
        ):
            found.extend((key.lower(), value) for value in values)
    return found


def _allows_requests(statement: dict, expected: str) -> bool:
    """Whether a statement allows an action of the service, or may."""
    if "NotAction" in statement:
        return True
    for action in values_of(statement.get("Action")):
        if not isinstance(action, str) or "${" in action:
            return True
        service = action.lower().partition(":")[0]
        if service == expected or "*" in service or "?" in service:
            return True
    return False


def _statement(statement: dict) -> tuple[Admits | None, str, list]:
    """Who an Allow statement lets in or why that is not known, and the
    blocks that it lists for requests from addresses."""
    if "NotPrincipal" not in statement:
        principal = statement.get("Principal")
        principals = (
            [item for group in principal.values() for item in values_of(group)]
            if isinstance(principal, dict)
            else values_of(principal)
        )
        if not principals:
            return None, UNREADABLE, []
        stars = [is_star(item) for item in principals]
        if True not in stars:
            if None in stars:
                return None, PRINCIPAL, []
            return Admits.PRINCIPALS, "", []
    # Everyone, or with NotPrincipal everyone but the listed principals.
    condition = statement.get("Condition")
    if not condition:
        return Admits.ANYONE, "", []
    blocks = _addresses(condition)
    if blocks is None:
        if limits(condition):
            return Admits.PRINCIPALS, "", []
        return None, CONDITION, []
    return Admits.ADDRESSES, "", blocks


def admitted(
    document: Any, subject: str = SUBJECT, service: str = SERVICE
) -> tuple[Admits | None, str]:
    """Who a policy document lets into a service, or None with the message."""
    found, cause = _admitted(document, service)
    return found, f"{subject} {cause}" if cause else ""


def _admitted(document: Any, service: str) -> tuple[Admits | None, str]:
    """Who a policy document lets in: the most that an Allow statement admits.

    None with the cause where a statement cannot be decided and no other
    statement lets everyone in.
    """
    if not isinstance(document, dict):
        return None, NOT_WRITTEN
    if document.get("Statement") is None:
        return None, NO_STATEMENT
    widest = Admits.PRINCIPALS
    cause = ""
    listed: list = []
    for statement in values_of(document["Statement"]):
        if not isinstance(statement, dict):
            cause = cause or UNREADABLE
            continue
        # A Deny lets nobody in. An effect that Terraform fills in may allow.
        if statement.get("Effect") == "Deny":
            continue
        if "NotAction" not in statement and not values_of(statement.get("Action")):
            # What it allows is not said, so it is not one for other services.
            cause = cause or UNREADABLE
            continue
        if not _allows_requests(statement, service):
            continue
        found, problem, blocks = _statement(statement)
        listed.extend(blocks)
        if found is None:
            cause = cause or problem
        elif ORDER.index(found) > ORDER.index(widest):
            widest = found
    if _is_whole_internet(listed):
        # The blocks of two statements can be the whole together.
        widest = Admits.ANYONE
    if cause and widest != Admits.ANYONE:
        return None, cause
    return widest, ""


def demands_login(enabled: list, anonymous: list) -> bool | None:
    """Whether a domain asks every request for a login, or None if unknown.

    Each list holds what is written for one argument: nothing where it is
    not set, which means off, and anything but a boolean where the value is
    not known.
    """
    if all(value is False for value in enabled) or True in anonymous:
        return False
    if all(value is True for value in enabled) and all(
        value is False for value in anonymous
    ):
        return True
    return None


@dataclass(frozen=True)
class Decision:
    """Who a domain lets in, or None with the gaps to record, each as where,
    code and message."""

    admits: Admits | None
    gaps: list[tuple[Any, str, str]] = field(default_factory=list)
    # Whether the login of the domain keeps out what its policy lets in.
    by_login: bool = False
    # The basis of the exposure where it is not known.
    unresolved: str = POLICY_UNRESOLVED_BASIS


def decide(
    results: List[Result], login: bool | None, unread: tuple[Any, str, str]
) -> Decision:
    """Who a domain lets in, from every policy document that applies to it.

    login is what demands_login found, and unread is the gap to record where
    that is None and the policy lets everyone in.
    """
    found = _by_policy(results)
    if login and found.admits != Admits.PRINCIPALS:
        # No policy, readable or not, lets a request past the login.
        return Decision(Admits.PRINCIPALS, by_login=True)
    if login is None and found.admits == Admits.ANYONE:
        return Decision(None, [unread], unresolved=LOGIN_UNRESOLVED_BASIS)
    return found


def _by_policy(results: List[Result]) -> Decision:
    states = [state for _, state, _, _ in results]
    if Admits.ANYONE in states:
        return Decision(Admits.ANYONE)
    undecided = [
        (owner, code, message)
        for owner, state, code, message in results
        if state is None
    ]
    if undecided:
        return Decision(None, undecided)
    return Decision(max(states, key=ORDER.index, default=Admits.PRINCIPALS))


def planned_document(value: Any) -> Any:
    """The document of a planned policy, which a plan holds as JSON text."""
    if not isinstance(value, str):
        return None
    try:
        return json.loads(value)
    except (json.JSONDecodeError, RecursionError):
        return None


def policies_hash(documents: list) -> str:
    """A hash of the policy documents of a domain, in any order.

    A document is hashed as it was read, and one that could not be read as
    it is written.
    """
    encoded = sorted(
        json.dumps(document, sort_keys=True, ensure_ascii=True, default=str)
        for document in documents
    )
    return hashlib.sha256(json.dumps(encoded).encode("utf-8")).hexdigest()
