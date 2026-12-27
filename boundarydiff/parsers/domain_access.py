"""The access policy of an OpenSearch or Elasticsearch domain.

A domain outside a VPC has its endpoint on the internet, and its access
policy decides who is let in. A statement that allows every principal lets
in requests that nobody signed. With a condition on the source address it
lets them in from those addresses. Any other statement names principals,
whose requests are signed, and a domain without a policy lets in only what
an identity policy of its account allows.

What a Deny takes away is not evaluated, and neither is fine-grained access
control, so a domain can admit fewer than is reported and never more than
the statements that were read.
"""

import hashlib
import ipaddress
import json
from typing import Any, List, Tuple

from boundarydiff.model.boundary import Admits
from boundarydiff.parsers.iam_datastores import BRACED, REFERENCE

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

UNDECIDED = "terraform.datastore_public_access_unresolved"
UNMATCHED = "terraform.domain_policy_unresolved"
NOT_WRITTEN = "Domain access policy is not written out"
PRINCIPAL = "Domain access policy has a principal that is not written out"
CONDITION = "Domain access policy has a Condition that is not evaluated"
UNREADABLE = "Domain access policy has a statement that cannot be read"
NO_STATEMENT = "Domain access policy has no Statement"

# From the fewest that are let in to the most.
ORDER = (Admits.PRINCIPALS, Admits.ADDRESSES, Admits.ANYONE)
SERVICE = "es"
# What a reference can start with whose value Terraform decides and that can
# therefore be a star. A resource or a data source gives an ARN or an ID.
OPEN_VALUES = frozenset(
    {"count", "each", "local", "module", "path", "self", "terraform", "var"}
)

# What the documents of one domain say: where a gap is recorded, who is let
# in or None, and the gap code and message for None.
Result = Tuple[Any, Admits | None, str, str]


def _values(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _is_star(value: Any) -> bool | None:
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
    for value in _values(values):
        if not isinstance(value, str):
            return None
        try:
            blocks.append(ipaddress.ip_network(value.strip(), strict=False))
        except ValueError:
            return None
    return blocks or None


def _allows_requests(statement: dict) -> bool:
    """Whether a statement allows an action of the service, or may."""
    if "NotAction" in statement:
        return True
    for action in _values(statement.get("Action")):
        if not isinstance(action, str) or "${" in action:
            return True
        service = action.lower().partition(":")[0]
        if service == SERVICE or "*" in service or "?" in service:
            return True
    return False


def _statement(statement: dict) -> tuple[Admits | None, str, list]:
    """Who an Allow statement lets in or why that is not known, and the
    blocks that it lists for requests from addresses."""
    if "NotPrincipal" not in statement:
        principal = statement.get("Principal")
        principals = (
            [item for group in principal.values() for item in _values(group)]
            if isinstance(principal, dict)
            else _values(principal)
        )
        if not principals:
            return None, UNREADABLE, []
        stars = [_is_star(item) for item in principals]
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
        return None, CONDITION, []
    return Admits.ADDRESSES, "", blocks


def admitted(document: Any) -> tuple[Admits | None, str]:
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
    for statement in _values(document["Statement"]):
        if not isinstance(statement, dict):
            cause = cause or UNREADABLE
            continue
        # A Deny lets nobody in. An effect that Terraform fills in may allow.
        if statement.get("Effect") == "Deny":
            continue
        if "NotAction" not in statement and not _values(statement.get("Action")):
            # What it allows is not said, so it is not one for other services.
            cause = cause or UNREADABLE
            continue
        if not _allows_requests(statement):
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


def decide(results: List[Result]) -> tuple[Admits | None, list[tuple[Any, str, str]]]:
    """Who a domain lets in, from every policy document that applies to it.

    Returns None with the gaps to record, each as where, code and message,
    when a document is undecided and none lets everyone in.
    """
    states = [state for _, state, _, _ in results]
    if Admits.ANYONE in states:
        return Admits.ANYONE, []
    undecided = [
        (owner, code, message)
        for owner, state, code, message in results
        if state is None
    ]
    if undecided:
        return None, undecided
    return max(states, key=ORDER.index, default=Admits.PRINCIPALS), []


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
