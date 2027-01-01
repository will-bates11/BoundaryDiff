"""Compare what two IAM policy documents allow.

A scan records the statements of a policy document as written. A change that
only removes access can then be told from one that adds some, the way
rbac_grants does for the rules of a Role.

A wrong answer would let a widening pass as a narrowing, so the comparison
proves what it can and reports everything else as unknown:

- Only a plain Allow statement is read as grants: Effect, Action, Resource,
  Principal, Condition, and Sid, with nothing else on it. Every other one,
  such as an Allow with NotAction, NotResource, or NotPrincipal, has to be
  the same on both sides.
- What the base denies has to be denied by the head as well. A Deny that is
  new takes access away and is no grant.
- A condition is part of a grant. Everything in a Condition has to hold, so a
  grant covers one that has the same conditions and more. A condition covers
  one of the same operator and key that takes fewer of its values, for the
  operators that let a value in and do not shut it out.
- A value that refers to a variable or another resource is not a known
  grant, even when the same text is on both sides: what it refers to can
  change without the document changing. The one exception is a principal that
  is a role of the same directory, which its address names.
- A value covers another only when it is the same text or a pattern whose
  match is certain. A wildcard is matched inside the name of an action and
  inside one part of an ARN, where its meaning is not in doubt. A pattern
  that IAM may read as matching nothing, such as an ARN with too few parts,
  covers only itself, so that replacing it with a working one is not scored
  as a narrowing.
"""

import json
import re
from collections.abc import Iterable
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

PLAIN_KEYS = frozenset(
    {"Sid", "Effect", "Action", "Resource", "Principal", "Condition"}
)
# The operators of a Condition that hold when one of their values matches.
# Fewer values let less in. Those of any other, such as StringNotEquals, have
# to be the same on both sides.
MATCHING = re.compile(
    r"(?:For(?:Any|All)Values?:)?(?:String(?:Equals(?:IgnoreCase)?|Like)"
    r"|Arn(?:Equals|Like)|IpAddress)(?:IfExists)?"
)
# Those of them whose values can hold a wildcard at any place.
LIKE = re.compile(r"(?:For(?:Any|All)Values?:)?StringLike(?:IfExists)?")
INDEX = r"(?:\[(?:\d+|\"[^\"$%{}]*\")\])?"
# A source scan writes the address within the directory, and a scan of a plan
# the whole address.
ROLE_REFERENCE = re.compile(
    rf"\$\{{\s*((?:module\.[\w-]+{INDEX}\.)*aws_iam_role\.[A-Za-z_][\w-]*{INDEX}\.arn)\s*\}}"
)
# Stands in front of the address of a role. No text of a principal has it.
DECLARED = "\x00"
BLOCK_KEYS = {"test", "variable", "values"}
# A principal is its type and identifier. This one stands for "*".
ANYONE = ("*", "*")
# The principals that name every AWS principal.
EVERY_AWS_PRINCIPAL = (ANYONE, ("AWS", "*"))

Principal = tuple[str, str] | None
# An operator, a key, and the values that it is compared with.
Condition = tuple[str, str, frozenset[str]]
# Who is allowed, to do what, to which resource, and when. An identity policy
# has no principal and a trust policy has no resource. A Deny is read the same
# way.
Grant = tuple[Principal, str, str | None, frozenset[Condition]]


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
        elif isinstance(item, (list, tuple, frozenset)):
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


def _condition_values(value: Any) -> frozenset[str] | None:
    values = value if isinstance(value, list) else [value]
    # A policy can hold true and 5 where IAM reads "true" and "5".
    texts = [
        json.dumps(item) if isinstance(item, (bool, int)) else item for item in values
    ]
    if not texts or not all(isinstance(item, str) for item in texts):
        return None
    return frozenset(texts)


def _conditions(value: Any) -> frozenset[Condition] | None:
    """What a Condition asks for, or None for one of another shape.

    A policy document holds an object of objects. The data source
    aws_iam_policy_document holds blocks.
    """
    written: list[tuple[Any, Any, Any]] = []
    if isinstance(value, dict):
        for operator, compared in value.items():
            if not isinstance(compared, dict):
                return None
            written.extend((operator, key, item) for key, item in compared.items())
    elif isinstance(value, list):
        for block in value:
            if not isinstance(block, dict) or block.keys() != BLOCK_KEYS:
                return None
            written.append((block["test"], block["variable"], block["values"]))
    else:
        return None
    found: dict[tuple[str, str], frozenset[str]] = {}
    for operator, key, item in written:
        values = _condition_values(item)
        if values is None or not isinstance(operator, str) or not isinstance(key, str):
            return None
        if (operator, key) in found:
            # Whether two blocks ask for both or for either is not assumed.
            return None
        found[operator, key] = values
    return frozenset((*asked, values) for asked, values in found.items())


Plain = tuple[list[Principal], list[str], list[str | None], frozenset[Condition]]


def _plain(statement: Any) -> Plain | None:
    """The parts of a plain statement, or None for any other statement."""
    if not isinstance(statement, dict) or not statement.keys() <= PLAIN_KEYS:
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
    conditions = _conditions(statement.get("Condition", {}))
    if resources is None or principals is None or conditions is None:
        return None
    # Action names are not case sensitive. Resources and principals are
    # compared as written.
    return principals, [action.lower() for action in actions], resources, conditions


def _listed(statements: Any) -> list:
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        raise _Unknown
    return [_with_declared_roles(statement) for statement in statements]


def _with_declared_roles(statement: Any) -> Any:
    """A statement with the address of each role that a principal refers to."""
    named = statement.get("Principal") if isinstance(statement, dict) else None
    if not isinstance(named, dict) or "AWS" not in named:
        return statement

    def declared(value: Any) -> Any:
        role = ROLE_REFERENCE.fullmatch(value) if isinstance(value, str) else None
        return DECLARED + role.group(1) if role else value

    who = named["AWS"]
    who = [declared(item) for item in who] if isinstance(who, list) else declared(who)
    return {**statement, "Principal": {**named, "AWS": who}}


class _Grants:
    """Grants that are added up, within the limit for one side."""

    def __init__(self) -> None:
        self.found: set[Grant] = set()
        self._count = 0

    def add(self, plain: Plain) -> None:
        principals, actions, resources, conditions = plain
        # Counted before the product is built, which can be far larger than
        # the document.
        self._count += len(principals) * len(actions) * len(resources)
        if self._count > MAX_GRANTS:
            raise _Unknown
        self.found.update(product(principals, actions, resources, [conditions]))


def _is_allow(statement: Any) -> bool:
    return isinstance(statement, dict) and statement.get("Effect") == "Allow"


def _document(statements: list) -> tuple[frozenset[Grant], tuple[str, ...]]:
    """The grants of the plain Allow statements, and every other statement
    but the Deny statements.

    The other statements are returned as sorted text, so that two documents
    hold the same ones exactly when the two values are equal.
    """
    if not _literal(statements):
        raise _Unknown
    grants = _Grants()
    others: list[str] = []
    for statement in statements:
        plain = _plain(statement)
        if _is_allow(statement) and plain is not None:
            grants.add(plain)
        elif not isinstance(statement, dict) or statement.get("Effect") != "Deny":
            others.append(json.dumps(statement, sort_keys=True))
    return frozenset(grants.found), tuple(sorted(others))


def _denials(statements: list) -> tuple[frozenset[Grant], frozenset[str]]:
    """What the statements deny, or may: the plain Deny statements like
    grants, and any other statement that is no Allow as text."""
    denied = _Grants()
    others: set[str] = set()
    for statement in statements:
        if _is_allow(statement):
            continue
        plain = _plain(statement)
        if plain is not None and statement.get("Effect") == "Deny":
            denied.add(plain)
            continue
        if isinstance(statement, dict):
            statement = {key: statement[key] for key in statement if key != "Sid"}
        others.add(json.dumps(statement, sort_keys=True))
    return frozenset(denied.found), frozenset(others)


def holds_denial(statements: Any) -> bool:
    """Whether a policy denies anything, or may: a statement that is not
    known to be an Allow counts."""
    listed = statements if isinstance(statements, list) else [statements]
    return not all(map(_is_allow, listed))


def denials_kept(before: Any, held: Iterable[Any]) -> bool:
    """Whether everything that a document denies is shown to be denied by the
    others, given the statements of each."""
    try:
        denied, others = _denials(_listed(before))
    except (_Unknown, TypeError, ValueError, RecursionError):
        return False
    kept: set[Grant] = set()
    kept_others: set[str] = set()
    for statements in held:
        try:
            more, more_others = _denials(_listed(statements))
        except (_Unknown, TypeError, ValueError, RecursionError):
            # A document that is not read keeps nothing.
            continue
        kept |= more
        kept_others |= more_others
    try:
        return others <= kept_others and not _uncovered(
            denied, frozenset(kept), _Budget(MAX_PATTERN_STEPS)
        )
    except _Unknown:
        return False


def without_everyone(statements: Any, conditional: bool) -> Any:
    """The statements without what the plain ones allow every principal.

    A setting of a bucket can take a policy for everyone out of effect. What
    is left then is what the statements allow the principals they name. A
    condition can keep a policy for everyone in effect, and whether it does is
    not known here. conditional says whether to leave such statements out.
    """
    left = []
    for statement in statements if isinstance(statements, list) else [statements]:
        plain = _plain(statement) if _is_allow(statement) else None
        left_out = plain is not None and (conditional or not plain[-1])
        if left_out and "Principal" in statement:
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


def _values_cover(base: Condition, head: Condition, budget: _Budget) -> bool:
    operator, key, values = base
    if (operator, key) != head[:2]:
        return False
    if values == head[2]:
        return True
    if not MATCHING.fullmatch(operator):
        return False
    left = head[2] - values
    return not left or bool(
        LIKE.fullmatch(operator)
        and all(
            any(_glob_covers(pattern, value, budget) for pattern in values)
            for value in left
        )
    )


def _conditions_cover(
    base: frozenset[Condition], head: frozenset[Condition], budget: _Budget
) -> bool:
    """Whether the head asks for all that the base asks for."""
    for asked in base - head:
        budget.spend()
        if not any(_values_cover(asked, condition, budget) for condition in head):
            return False
    return True


def _covers(base: Grant, head: Grant, budget: _Budget) -> bool:
    base_who, base_action, base_resource, asked = base
    head_who, head_action, head_resource, conditions = head
    if not _principal_covers(base_who, head_who):
        return False
    if not _action_covers(base_action, head_action, budget):
        return False
    if not _conditions_cover(asked, conditions, budget):
        return False
    if base_resource is None or head_resource is None:
        return base_resource is None and head_resource is None
    return _resource_covers(base_resource, head_resource, budget)


def _is_pattern(grant: Grant) -> bool:
    who, action, resource, _ = grant
    return (
        who in EVERY_AWS_PRINCIPAL
        or _wild(action)
        or (resource is not None and _wild(resource))
    )


def _uncovered(
    grants: frozenset[Grant], others: frozenset[Grant], budget: _Budget
) -> int:
    """How many of grants no grant of others covers.

    What a value with a reference covers beyond the same text is not known, so
    one with a reference covers only what is written like it.
    """
    # The same grant with other conditions, which needs no pattern.
    alike: dict[tuple, list[Grant]] = {}
    for grant in others:
        if _literal(grant[3]):
            alike.setdefault(grant[:3], []).append(grant)
    candidates = [
        grant
        for grant in grants
        if grant not in others
        and not any(_covers(near, grant, budget) for near in alike.get(grant[:3], ()))
    ]
    patterns = [grant for grant in others if _is_pattern(grant) and _literal(grant)]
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
        base, head = _listed(before), _listed(after)
        base_grants, base_others = _document(base)
        head_grants, head_others = _document(head)
        if base_others != head_others or not denials_kept(base, [head]):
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


def _touches(statement: dict, services: frozenset[str]) -> bool:
    """Whether a statement is, or may be, about an action of the services."""
    actions = _texts(statement.get("Action"))
    if actions is None:
        # Everything but what NotAction lists, or nothing that is read.
        return True
    return any(_is_of(action.lower(), services) for action in actions)


def _is_of(action: str, services: frozenset[str]) -> bool:
    if not _literal(action):
        return True
    named = action.partition(":")[0]
    budget = _Budget(MAX_PATTERN_STEPS)
    return any(_glob_covers(named, service, budget) for service in services)


def about_none_of(statements: Any, services: frozenset[str]) -> bool:
    """Whether a document was read and allows no action of the services."""
    if not isinstance(statements, list) or not statements:
        return False
    try:
        return all(
            isinstance(statement, dict)
            and (not _is_allow(statement) or not _touches(statement, services))
            for statement in statements
        )
    except _Unknown:
        return False


def access_may_widen(before: Any, after: Any, services: frozenset[str]) -> bool:
    """Whether a policy may allow more on some services than it did.

    before and after are the recorded statements. grant_changes needs to read
    all of both documents, and this one what is new in after and about the
    services. What cannot be read there counts as wider.
    """
    try:
        base, head = _listed(before), _listed(after)
        denials = [
            statement
            for statement in base
            if not _is_allow(statement)
            and not (isinstance(statement, dict) and not _touches(statement, services))
        ]
        if not denials_kept(denials, [head]):
            return True
        allowed, new = _Grants(), _Grants()
        for statement in base:
            plain = _plain(statement) if _is_allow(statement) else None
            if plain is not None:
                allowed.add(plain)
        for statement in head:
            if (
                not _is_allow(statement)
                or statement in base
                or not _touches(statement, services)
            ):
                continue
            plain = _plain(statement)
            if plain is None:
                return True
            principals, actions, resources, conditions = plain
            actions = [action for action in actions if _is_of(action, services)]
            new.add((principals, actions, resources, conditions))
        return bool(
            _uncovered(
                frozenset(new.found),
                frozenset(allowed.found),
                _Budget(MAX_PATTERN_STEPS),
            )
        )
    except (_Unknown, TypeError, ValueError, RecursionError):
        return True
