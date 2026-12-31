"""Which web identities the trust policy of an IAM role lets in.

A Kubernetes service account assumes a role through the OIDC provider of its
cluster, with sts:AssumeRoleWithWebIdentity. The provider presents it as the
subject system:serviceaccount:<namespace>:<name>, and the trust policy
compares that subject in a condition on the key <issuer>:sub.

The answer hides a relationship when it is no, so it is no only where every
statement was read and none can match. The issuer is not compared, because
the scan does not know the one of the cluster. Any other condition can only
narrow what the subject allows, and is not evaluated.
"""

import re
from collections.abc import Iterator
from fnmatch import fnmatchcase
from typing import Any

WEB_IDENTITY = "sts:assumerolewithwebidentity"
SUBJECT_KEY = ":sub"
AUDIENCE_KEY = ":aud"
SUBJECT_PARTS = 4
# A service account that nothing names. A pattern that matches it matches all.
ANY_SERVICE_ACCOUNT = "system:serviceaccount:\x00:\x00"
# What stands before the organization in the subjects of the providers that
# serve many of them. Anyone can have an organization there, so a pattern with
# a wildcard in its place lets everyone in, whatever comes after it.
BEFORE_TENANT = ("repo:", "project_path:", "organization:")
SHARED_ISSUERS = (
    "token.actions.githubusercontent.com",
    "gitlab.com",
    "app.terraform.io",
    "agent.buildkite.com",
)
WILDCARD = re.compile(r"[*?]")
# The providers that IAM knows without a resource for them. Each signs for the
# applications of everyone, which the audience alone tells apart.
PUBLIC_PROVIDERS = frozenset(
    {
        "accounts.google.com",
        "cognito-identity.amazonaws.com",
        "graph.facebook.com",
        "www.amazon.com",
    }
)
APPLICATION_KEYS = (AUDIENCE_KEY, ":app_id", SUBJECT_KEY)
# How a user signed in, which is no matter of whose application it was.
METHOD_KEY = ":amr"
# Whether each operator takes wildcards, and whether it ignores case.
OPERATORS = {
    "stringequals": (False, False),
    "stringequalsignorecase": (False, True),
    "stringlike": (True, False),
}


def matches(pattern: str, value: str) -> bool:
    # IAM has no character classes, so a bracket stands for itself.
    return fnmatchcase(value, pattern.replace("[", "[[]"))


def _any(results: Iterator[bool | None]) -> bool | None:
    """Whether one is true. None where that hangs on one that is not known."""
    answer: bool | None = False
    for result in results:
        if result:
            return True
        if result is None:
            answer = None
    return answer


def _texts(value: Any) -> list | None:
    if isinstance(value, str):
        return [value]
    return value if isinstance(value, list) else None


def _allows_action(statement: dict) -> bool | None:
    actions = _texts(statement.get("Action"))
    if actions is None:
        return None

    def allows(action: Any) -> bool | None:
        if not isinstance(action, str) or "${" in action:
            return None
        return matches(action.lower(), WEB_IDENTITY)

    return _any(map(allows, actions))


def _allows_provider(statement: dict) -> bool | None:
    """Whether a principal can be an OIDC provider."""
    principal = statement.get("Principal")
    if principal == "*":
        return True
    if not isinstance(principal, dict):
        return None

    def allows(kind: str, name: Any) -> bool | None:
        if not isinstance(name, str):
            return None
        if kind != "Federated":
            return name == "*"
        # A provider that Terraform creates is a reference. Which one it is
        # shows in the subject.
        return name == "*" or ":oidc-provider/" in name or "${" in name

    return _any(
        allows(kind, name)
        for kind, names in principal.items()
        for name in (names if isinstance(names, list) else [names])
    )


def _conditions(statement: dict) -> list[tuple[str, str, Any]] | None:
    """(operator, key, values) of every condition, or None for another shape.

    A policy document holds an object of objects. The data source
    aws_iam_policy_document holds blocks.
    """
    written = statement.get("Condition")
    found: list[tuple[Any, Any, Any]] = []
    if written is None:
        return []
    if isinstance(written, dict):
        for operator, compared in written.items():
            if not isinstance(compared, dict):
                return None
            found.extend((operator, key, value) for key, value in compared.items())
    elif isinstance(written, list):
        for block in written:
            if not isinstance(block, dict):
                return None
            found.append(
                (block.get("test"), block.get("variable"), block.get("values"))
            )
    else:
        return None
    if not all(isinstance(part, str) for item in found for part in item[:2]):
        return None
    return found


def _operator(name: str) -> tuple[bool, bool] | None:
    # A token has one subject, so the set operators and the suffix for an
    # absent key change nothing.
    return OPERATORS.get(name.lower().rpartition(":")[2].removesuffix("ifexists"))


def _is_subject(pattern: str, wild: bool, namespace: str | None, name: str) -> bool:
    if namespace is not None:
        subject = f"system:serviceaccount:{namespace}:{name}"
        return matches(pattern, subject) if wild else pattern == subject
    parts = pattern.split(":")
    if wild and len(parts) < SUBJECT_PARTS:
        # A star stands for the namespace and what is around it.
        return True
    return parts[:2] == ["system", "serviceaccount"] and (
        matches(parts[-1], name) if wild else parts[-1] == name
    )


def _allows_subject(statement: dict, namespace: str | None, name: str) -> bool | None:
    conditions = _conditions(statement)
    if conditions is None:
        return None
    answer: bool | None = True
    for operator, key, value in conditions:
        if key.endswith("}"):
            # The whole key is a reference, which can be that of the subject.
            answer = None
            continue
        if not key.lower().endswith(SUBJECT_KEY):
            continue
        known = _operator(operator)
        patterns = _texts(value)
        if known is None or patterns is None:
            answer = None
            continue
        wild, folds = known

        def allows(pattern: Any, wild=wild, folds=folds) -> bool | None:
            if not isinstance(pattern, str) or "${" in pattern:
                return None
            if folds:
                pattern = pattern.lower()
            return _is_subject(pattern, wild, namespace, name)

        allowed = _any(map(allows, patterns))
        if allowed is False:
            return False
        if allowed is None:
            answer = None
    return answer


def trusts(statements: Any, namespace: str | None, name: str) -> bool | None:
    """Whether a trust policy lets a service account assume its role.

    None means that the statements do not settle it. A namespace of None is
    one that is not known, and then only the name is compared. A Deny is not
    evaluated, so a service account that one refuses counts as let in.
    """
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return None

    def allows(statement: Any) -> bool | None:
        if not isinstance(statement, dict):
            return None
        effect = statement.get("Effect")
        if effect != "Allow":
            return False if effect == "Deny" else None
        parts = [
            _allows_action(statement),
            _allows_provider(statement),
            _allows_subject(statement, namespace, name),
        ]
        if False in parts:
            return False
        return None if None in parts else True

    return _any(map(allows, statements))


def _every_tenant(pattern: str, key: str) -> bool:
    """Whether a pattern for the subject leaves open whose subject it is."""
    wildcard = WILDCARD.search(pattern)
    if wildcard is None or "*" not in pattern:
        return False
    written = pattern[: wildcard.start()]
    if written in BEFORE_TENANT:
        return True
    if key.lower().startswith(SHARED_ISSUERS) and any(
        part.startswith(written) for part in BEFORE_TENANT
    ):
        return True
    return matches(pattern, ANY_SERVICE_ACCOUNT)


def _wild_patterns(operator: str, value: Any) -> list[str]:
    """The patterns of a condition whose operator takes wildcards."""
    known = _operator(operator)
    if not known or not known[0]:
        return []
    return [pattern for pattern in _texts(value) or [] if isinstance(pattern, str)]


def _every_application(conditions: list[tuple[str, str, Any]]) -> bool:
    return all(
        key.lower().endswith(METHOD_KEY)
        or (
            key.lower().endswith(APPLICATION_KEYS)
            and any(
                set(pattern) == {"*"} for pattern in _wild_patterns(operator, value)
            )
        )
        for operator, key, value in conditions
    )


def lets_every_subject_in(statement: dict) -> bool:
    """Whether an Allow statement admits every subject of an OIDC provider.

    A condition on the audience does not tell the subjects of one provider
    apart, except for the providers that everyone shares. Any other condition
    may, so a statement with one does not count.
    """
    principal = statement.get("Principal")
    if not _allows_action(statement) or not isinstance(principal, dict):
        return False
    if "*" in principal.values():
        # Not a matter of the provider, and a flag of its own.
        return False
    conditions = _conditions(statement)
    if conditions is None:
        return False
    providers = _texts(principal.get("Federated")) or []
    if any(
        provider in PUBLIC_PROVIDERS
        for provider in providers
        if isinstance(provider, str)
    ) and _every_application(conditions):
        return True
    return bool(_allows_provider(statement)) and all(
        key.lower().endswith(AUDIENCE_KEY)
        or (
            key.lower().endswith(SUBJECT_KEY)
            and any(
                _every_tenant(pattern, key)
                for pattern in _wild_patterns(operator, value)
            )
        )
        for operator, key, value in conditions
    )
