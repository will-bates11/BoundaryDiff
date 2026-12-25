"""Record what decides ClusterRole aggregation.

A ClusterRole with an aggregationRule receives the rules of every ClusterRole
its selectors match, so the labels of a ClusterRole can grant access that its
own rules do not show.
"""

import json
import re
from collections.abc import Iterable
from typing import Any

# The built-in admin, edit and view roles select on labels with this prefix.
# They exist in every cluster and are rarely declared in the scanned files.
AGGREGATE_LABEL_PREFIX = "rbac.authorization.k8s.io/aggregate-to-"
# The characters of a label key, which is an optional DNS prefix, a slash, and
# a name. A star is not one of them, so a trailing star can mark a prefix.
NAMED_LABEL_KEY = re.compile(r"[A-Za-z0-9._/-]+\*?")
# 253 for the prefix, the slash, and 63 for the name.
MAX_LABEL_KEY = 317


def _plain(value: Any) -> Any:
    """A copy of a manifest value that JSON can hold, or else its text.

    YAML can produce dates, sets, keys that are not text, and structures that
    contain themselves. An artifact has to be written and compared whatever a
    manifest holds.
    """
    try:
        return json.loads(json.dumps(value, default=str, allow_nan=False))
    except (TypeError, ValueError, RecursionError):
        return str(value)


def _key_text(key: Any) -> str | None:
    """A label key as it reads once a manifest is converted to JSON."""
    try:
        return next(iter(json.loads(json.dumps({key: None}))))
    except (TypeError, ValueError):
        return None


def named_label_keys(values: Iterable[str]) -> tuple[str, ...]:
    """Check the label keys a scan was told decide aggregation.

    The keys come from the command line. One that could never be a label key
    is rejected, because it would match nothing and the scan would look as if
    it had covered the label.
    """
    keys = set()
    for value in values:
        if (
            not isinstance(value, str)
            or len(value) > MAX_LABEL_KEY
            or not NAMED_LABEL_KEY.fullmatch(value)
        ):
            raise ValueError(
                f"Invalid aggregation label key {value!r}: expected a label "
                "key, or the start of one followed by *"
            )
        keys.add(value)
    return tuple(sorted(keys))


def _is_named(key: str, label_keys: Iterable[str]) -> bool:
    return any(
        key.startswith(named[:-1]) if named.endswith("*") else key == named
        for named in label_keys
    )


def selector_keys(aggregation_rule: Any) -> set[str]:
    """Label keys that the selectors of an aggregationRule name.

    Every operator counts. A selector with DoesNotExist or NotIn matches a
    role that lacks the label, so adding or removing it matters either way.
    """
    selectors = (
        aggregation_rule.get("clusterRoleSelectors")
        if isinstance(aggregation_rule, dict)
        else None
    )
    keys: list[Any] = []
    for selector in selectors if isinstance(selectors, list) else []:
        if not isinstance(selector, dict):
            continue
        labels = selector.get("matchLabels")
        if isinstance(labels, dict):
            keys.extend(labels)
        expressions = selector.get("matchExpressions")
        if isinstance(expressions, list):
            keys.extend(
                item.get("key") for item in expressions if isinstance(item, dict)
            )
    return {text for text in map(_key_text, keys) if text is not None}


def aggregation_metadata(
    document: dict, named_keys: set[str], label_keys: tuple[str, ...] = ()
) -> dict[str, Any]:
    """Node metadata for the aggregation of one ClusterRole document.

    Only labels that can decide aggregation are kept, so a label that changes
    with every release, such as a chart version, does not change the node.
    Labels that are not a mapping are kept as written: the node then differs
    from any node whose labels were understood.

    named_keys are the keys that selectors in the scan name. label_keys are
    the keys the scan was told about, from named_label_keys. They are recorded
    on the node, because the labels of two scans that were told different keys
    do not compare: a label missing from one record may only have been
    outside what that scan kept.
    """
    labels = (document.get("metadata") or {}).get("labels")
    labels = {} if labels is None else _plain(labels)
    if isinstance(labels, dict):
        labels = {
            key: value
            for key, value in labels.items()
            if key.startswith(AGGREGATE_LABEL_PREFIX)
            or key in named_keys
            or _is_named(key, label_keys)
        }
    metadata: dict[str, Any] = {"aggregation_labels": labels}
    if label_keys:
        metadata["aggregation_label_keys"] = list(label_keys)
    if document.get("aggregationRule") is not None:
        metadata["aggregation_rule"] = _plain(document["aggregationRule"])
    return metadata
