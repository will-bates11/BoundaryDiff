"""Compare what two versions of a Kubernetes Role grant."""

from itertools import product
from typing import Any

# A rule grants the product of its lists. Past this many grants on one side
# the comparison is abandoned, so a manifest cannot make a diff run for long.
MAX_GRANTS = 10_000
ALL = "*"
FIELDS = ("apiGroups", "resources", "resourceNames", "verbs", "nonResourceURLs")

Grant = tuple[str | None, ...]


def _strings(value: Any) -> list[str] | None:
    if value is None:
        return []
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return value
    return None


def role_grants(rules: Any) -> set[Grant] | None:
    """Every grant a rule list writes out, or None when it cannot be listed.

    Rules come from a manifest or an artifact and are untrusted. A rule that
    Kubernetes would reject, or would read differently than this does, makes
    the whole list unknown: a resource rule needs groups, resources and verbs,
    a URL rule needs URLs and verbs and nothing else, and neither may hold a
    key that is not read here.
    """
    if rules is None:
        return set()
    if not isinstance(rules, list):
        return None
    grants: set[Grant] = set()
    remaining = MAX_GRANTS
    for rule in rules:
        if not isinstance(rule, dict) or not set(rule) <= set(FIELDS):
            return None
        values = [_strings(rule.get(field)) for field in FIELDS]
        if any(value is None for value in values):
            return None
        groups, resources, names, verbs, urls = values
        if urls:
            if groups or resources or names or not verbs:
                return None
            parts: tuple[list, ...] = (urls, verbs)
        elif groups and resources and verbs:
            # No names means every name, which None stands for.
            parts = (groups, resources, names or [None], verbs)
        else:
            return None
        size = 1
        for part in parts:
            size *= len(part)
        remaining -= size
        if remaining < 0:
            return None
        grants.update(product(*parts))
    return grants


def _covered(grant: Grant, others: set[Grant]) -> bool:
    """Whether a grant is written in the other side, or implied by a wildcard.

    Values are compared as written. Only the plain wildcard, and a rule
    without names, are taken to cover more than themselves, so a pattern such
    as pods/* or /healthz/* covers nothing but an identical pattern.
    """
    wider = [
        (value,) if value == widest else (value, widest)
        for value, widest in zip(grant, _WIDEST[len(grant)])
    ]
    return any(candidate in others for candidate in product(*wider))


# What covers every value at each position of a resource grant (group,
# resource, name, verb) and of a URL grant (URL, verb).
_WIDEST = {4: (ALL, ALL, None, ALL), 2: (ALL, ALL)}


def grant_changes(before: Any, after: Any) -> tuple[int, int] | None:
    """Grants that the rules gain and lose, or None when that is unknown.

    A grant is gained when the other side neither writes it nor covers it
    with a wildcard, so rules that only shrink gain nothing.
    """
    old = role_grants(before)
    new = role_grants(after)
    if old is None or new is None:
        return None
    return (
        sum(not _covered(grant, old) for grant in new),
        sum(not _covered(grant, new) for grant in old),
    )
