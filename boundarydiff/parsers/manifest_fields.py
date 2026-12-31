"""Fields that the API server fills in or takes as absent."""

from typing import Any

# The mappings whose keys select pods and namespaces. A null value in one is
# an empty text.
LABEL_MAPPINGS = frozenset({"labels", "matchLabels"})
# The fields of a label selector. The selector of a Service has labels in
# their place.
SELECTOR_FIELDS = frozenset({"matchExpressions", "matchLabels"})


def _is_label(owner: Any, key: Any) -> bool:
    return owner in LABEL_MAPPINGS or (
        owner == "selector" and key not in SELECTOR_FIELDS
    )


def drop_nulls(document: Any) -> None:
    """Take the fields without a value out of a document, in place.

    A null label must not go: a selector that lost one would select more.
    Without recursion, because the nesting can be deep, and each part once,
    because an alias can make a part hold itself.
    """
    seen: set[int] = set()
    waiting = [("", document)]
    while waiting:
        owner, value = waiting.pop()
        if not isinstance(value, (dict, list)) or id(value) in seen:
            continue
        seen.add(id(value))
        if isinstance(value, list):
            waiting.extend((owner, item) for item in value)
            continue
        for key in [key for key, item in value.items() if item is None]:
            if _is_label(owner, key):
                value[key] = ""
            elif owner != "annotations":
                # What reads an annotation says what one without a value is.
                del value[key]
        waiting.extend(value.items())


def name_generated(doc: dict) -> None:
    """Name a resource whose name the API server generates by its prefix and
    an asterisk, which no name can hold."""
    metadata = doc.get("metadata")
    if not isinstance(metadata, dict) or metadata.get("name"):
        return
    prefix = metadata.get("generateName")
    if isinstance(prefix, str) and prefix:
        metadata["name"] = f"{prefix}*"
