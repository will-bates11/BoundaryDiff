"""Compare what two IAM policy documents allow.

A scan records the statements of a policy document as written. A change that
only removes access can then be told from one that adds some, the way
rbac_grants does for the rules of a Role.

A wrong answer would let a widening pass as a narrowing, so the comparison
proves what it can and reports everything else as unknown:

- Only a plain Allow statement is read as grants: Effect, Action, Resource,
  Principal, and Sid, with nothing else on it. Every other statement, such
  as a Deny or one with a Condition, NotAction, NotResource, or NotPrincipal,
  has to be the same on both sides. Removing a Deny or loosening a condition
  widens access, and neither is modeled.
- A value that refers to a variable or another resource is not a known
  grant, even when the same text is on both sides: what it refers to can
  change without the document changing.
- A value covers another only when it is the same text or a pattern whose
  match is certain. A wildcard is matched inside the name of an action and
  inside one part of an ARN, where its meaning is not in doubt. A pattern
  that IAM may read as matching nothing, such as an ARN with too few parts,
  covers only itself, so that replacing it with a working one is not scored
  as a narrowing.
"""

import json
from itertools import product
from typing import Any

# A side with more grants than this is not compared.
MAX_GRANTS = 10_000
# The longest ARN that IAM accepts. A longer value covers only itself.
MAX_PATTERN = 2048
# Comparisons of a grant with a pattern grant of the other side.
MAX_PATTERN_CHECKS = 100_000
# Characters examined while matching patterns. Artifacts are untrusted input,
# and a crafted pair of patterns makes one match cost the product of their
# lengths.
MAX_PATTERN_STEPS = 2_000_000
# The parts of an ARN: arn, partition, service, region, account, resource.
ARN_PARTS = 6

PLAIN_KEYS = frozenset({"Sid", "Effect", "Action", "Resource", "Principal"})
# A principal is its type and identifier. This one stands for "*".
ANYONE = ("*", "*")
# The principals that name every AWS principal.
EVERY_AWS_PRINCIPAL = (ANYONE, ("AWS", "*"))

Principal = tuple[str, str] | None
# Who is allowed, to do what, to which resource. An identity policy has no
# principal and a trust policy has no resource.
Grant = tuple[Principal, str, str | None]


class _Unknown(Exception):
    """The comparison cannot be finished within its limits."""


class _Budget:
    def __init__(self, steps: int) -> None:
        self.steps = steps

    def spend(self) -> None:
        self.steps -= 1
        if self.steps < 0:
            raise _Unknown


def _literal(value: Any) -> bool:
    """Whether no text anywhere in a value is a Terraform reference.

    The scan writes a reference, a function call, or any other expression as
    text that holds an interpolation or a template directive.
    """
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            if "${" in item or "%{" in item:
                return False
        elif isinstance(item, dict):
            pending.extend(item)
            pending.extend(item.values())
        elif isinstance(item, (list, tuple)):
            pending.extend(item)
    return True


def _texts(value: Any) -> list[str] | None:
    """One text, or a list of at least one text."""
    values = [value] if isinstance(value, str) else value
    if not isinstance(values, list) or not values:
        return None
    return values if all(isinstance(item, str) for item in values) else None


def _principals(value: Any) -> list[Principal] | None:
    if isinstance(value, str):
        return [ANYONE] if value == "*" else None
    if not isinstance(value, dict) or not value:
        return None
    principals: list[Principal] = []
    for kind, identifiers in value.items():
        names = _texts(identifiers)
        if not isinstance(kind, str) or names is None:
            return None
        principals.extend((kind, name) for name in names)
    return principals


def _plain_allow(
    statement: Any,
) -> tuple[list[Principal], list[str], list[str | None]] | None:
    """The parts of a plain Allow statement, or None for any other statement."""
    if not isinstance(statement, dict) or not statement.keys() <= PLAIN_KEYS:
        return None
    if statement.get("Effect") != "Allow":
        return None
    actions = _texts(statement.get("Action"))
    if actions is None:
        return None
    resources: list[str | None] | None = [None]
    if "Resource" in statement:
        resources = _texts(statement["Resource"])
    principals: list[Principal] | None = [None]
    if "Principal" in statement:
        principals = _principals(statement["Principal"])
    if resources is None or principals is None:
        return None
    # Action names are not case sensitive. Resources and principals are
    # compared as written.
    return principals, [action.lower() for action in actions], resources


def _document(statements: Any) -> tuple[frozenset[Grant], tuple[str, ...]]:
    """The grants of the plain Allow statements, and every other statement.

    The other statements are returned as sorted text, so that two documents
    hold the same ones exactly when the two values are equal.
    """
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not _literal(statements):
        raise _Unknown
    grants: set[Grant] = set()
    others: list[str] = []
    count = 0
    for statement in statements:
        plain = _plain_allow(statement)
        if plain is None:
            others.append(json.dumps(statement, sort_keys=True))
            continue
        principals, actions, resources = plain
        # Counted before the product is built, which can be far larger than
        # the document.
        count += len(principals) * len(actions) * len(resources)
        if count > MAX_GRANTS:
            raise _Unknown
        grants.update(product(principals, actions, resources))
    return frozenset(grants), tuple(sorted(others))


def without_everyone(statements: Any) -> Any:
    """The statements without what the plain ones allow every principal.

    A setting of a bucket can take a policy for everyone out of effect. What
    is left then is what the statements allow the principals they name.
    """
    left = []
    for statement in statements if isinstance(statements, list) else [statements]:
        if _plain_allow(statement) and "Principal" in statement:
            named = statement["Principal"]
            if not isinstance(named, dict):
                continue
            kept = {}
            for kind, identifiers in named.items():
                names = [
                    name
                    for name in _texts(identifiers) or []
                    if (kind, name) not in EVERY_AWS_PRINCIPAL
                ]
                if names:
                    kept[kind] = names
            if not kept:
                continue
            statement = {**statement, "Principal": kept}
        left.append(statement)
    return left


def _wild(text: str) -> bool:
    return "*" in text or "?" in text


def _glob_covers(pattern: str, value: str, budget: _Budget) -> bool:
    """Whether everything that value matches, pattern matches too.

    Both can hold the IAM wildcards. A star in value stands for any text, so
    only a star in pattern covers it, and a question mark in value is covered
    by a question mark or a star. That is sufficient and not necessary: two
    patterns can match the same texts without one being found to cover the
    other, and then neither is.
    """
    if pattern == value:
        return True
    if not _wild(pattern) or max(len(pattern), len(value)) > MAX_PATTERN:
        return False
    at = position = 0
    star = -1
    resume = 0
    while position < len(value):
        budget.spend()
        symbol = pattern[at] if at < len(pattern) else None
        if symbol == "*":
            star, resume = at, position
            at += 1
        elif symbol is not None and (
            value[position] != "*" if symbol == "?" else symbol == value[position]
        ):
            at += 1
            position += 1
        elif star >= 0:
            # Let the last star take one more character of value.
            resume += 1
            at, position = star + 1, resume
        else:
            return False
    return all(symbol == "*" for symbol in pattern[at:])


def _principal_covers(base: Principal, head: Principal) -> bool:
    if base == head:
        return True
    # Whether "*" takes in a service or a federated principal is not assumed,
    # and neither is what a star of another type matches.
    return base in EVERY_AWS_PRINCIPAL and head is not None and head[0] == "AWS"


def _action_covers(pattern: str, value: str, budget: _Budget) -> bool:
    if pattern in (value, "*"):
        return True
    service, colon, name = pattern.partition(":")
    head_service, head_colon, head_name = value.partition(":")
    if not colon or not head_colon or service != head_service:
        return False
    return _glob_covers(name, head_name, budget)


def _resource_covers(pattern: str, value: str, budget: _Budget) -> bool:
    if pattern in (value, "*"):
        return True
    parts = pattern.split(":", ARN_PARTS - 1)
    head_parts = value.split(":", ARN_PARTS - 1)
    if len(parts) != ARN_PARTS or len(head_parts) != ARN_PARTS:
        return False
    # The last part holds the rest of the ARN, colons included.
    return all(map(_glob_covers, parts, head_parts, [budget] * ARN_PARTS))


def _covers(base: Grant, head: Grant, budget: _Budget) -> bool:
    base_who, base_action, base_resource = base
    head_who, head_action, head_resource = head
    if not _principal_covers(base_who, head_who):
        return False
    if not _action_covers(base_action, head_action, budget):
        return False
    if base_resource is None or head_resource is None:
        return base_resource is None and head_resource is None
    return _resource_covers(base_resource, head_resource, budget)


def _is_pattern(grant: Grant) -> bool:
    who, action, resource = grant
    return (
        who in EVERY_AWS_PRINCIPAL
        or _wild(action)
        or (resource is not None and _wild(resource))
    )


def _uncovered(
    grants: frozenset[Grant], others: frozenset[Grant], budget: _Budget
) -> int:
    """How many of grants no grant of others covers."""
    candidates = [grant for grant in grants if grant not in others]
    patterns = [grant for grant in others if _is_pattern(grant)]
    if len(candidates) * len(patterns) > MAX_PATTERN_CHECKS:
        raise _Unknown
    return sum(
        not any(_covers(pattern, grant, budget) for pattern in patterns)
        for grant in candidates
    )


def grant_changes(before: Any, after: Any) -> tuple[int, int] | None:
    """Counts of grants that after adds and that it removes, or None.

    before and after are the recorded statements of two policy documents.
    None means that the direction of the change is not established.
    """
    try:
        base_grants, base_others = _document(before)
        head_grants, head_others = _document(after)
        if base_others != head_others:
            return None
        budget = _Budget(MAX_PATTERN_STEPS)
        return (
            _uncovered(head_grants, base_grants, budget),
            _uncovered(base_grants, head_grants, budget),
        )
    except (_Unknown, TypeError, ValueError, RecursionError):
        # A statement that cannot be written as text, for example one nested
        # too deeply, is not one that can be compared.
        return None
