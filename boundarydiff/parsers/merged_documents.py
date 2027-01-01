"""The IAM policy documents that a directory of Terraform source writes out.

A data source aws_iam_policy_document can take over the statements of others,
and a policy can be in a file. Both are read where the scan holds all of it.
"""

import json
from collections.abc import Callable, Mapping
from typing import Any

from boundarydiff.parsers.iam_policy import (
    DATA_REFERENCE,
    PolicySources,
    data_policy_document,
    read_policy_document,
)

SOURCES = "source_policy_documents"
OVERRIDES = "override_policy_documents"
# The elements that the provider knows. It reads their names without regard to
# case and drops any other, so a document with one is not taken over here.
ELEMENTS = frozenset(
    {
        "Action",
        "Condition",
        "Effect",
        "NotAction",
        "NotPrincipal",
        "NotResource",
        "Principal",
        "Resource",
        "Sid",
    }
)
# Documents that take over each other twice double with each step.
MAX_STATEMENTS = 1000


def read_policy_file(read_file: Callable[[str], str | None], path: str) -> Any:
    """The JSON of a file of the scan, or None for one that is not read.

    The text of a file is no template. What looks like an expression in it,
    which a policy variable such as ${aws:username} does, is written with the
    escape that Terraform source needs for it, so that nothing reads it as a
    reference.
    """
    text = read_file(path)
    if text is None:
        return None
    try:
        return _escaped(json.loads(text))
    except (ValueError, RecursionError):
        return None


def _escaped(value: Any) -> Any:
    if isinstance(value, str):
        return value.replace("${", "$${").replace("%{", "%%{")
    if isinstance(value, list):
        return [_escaped(item) for item in value]
    if isinstance(value, dict):
        return {_escaped(key): _escaped(item) for key, item in value.items()}
    return value


def read_data_documents(
    bodies: Mapping[str, Any],
    sources: PolicySources,
    listed: Callable[[Any], list | None],
) -> None:
    """Add the documents of a directory to what its policies can refer to.

    listed gives the elements of an argument, or None where they are not
    known. A document is read once all that it takes over are. Those that take
    over each other never are, and have no document.
    """
    taken: dict[str, dict[str, list | None]] = {}
    waiting: dict[str, set[str]] = {}
    needed_by: dict[str, list[str]] = {}
    ready = []
    for name, body in bodies.items():
        sources.named[name] = None
        taken[name] = {
            argument: listed(body[argument])
            for argument in (SOURCES, OVERRIDES)
            if isinstance(body, dict) and body.get(argument) is not None
        }
        needed = {
            reference.group(1)
            for items in taken[name].values()
            for item in items or ()
            if isinstance(item, str)
            and (reference := DATA_REFERENCE.fullmatch(item.strip()))
        }
        waiting[name] = needed & bodies.keys()
        for other in waiting[name]:
            needed_by.setdefault(other, []).append(name)
        if not waiting[name]:
            ready.append(name)
    while ready:
        name = ready.pop()
        sources.named[name] = _document(bodies[name], taken[name], sources)
        for other in needed_by.get(name, ()):
            waiting[other].discard(name)
            if not waiting[other]:
                ready.append(other)


def _document(
    body: Any, taken: dict[str, list | None], sources: PolicySources
) -> dict | None:
    if not isinstance(body, dict):
        return None
    own = data_policy_document(
        {
            name: value
            for name, value in body.items()
            if name not in (SOURCES, OVERRIDES)
        }
    )
    if own is None or not taken:
        return own
    merged: list[dict] = []
    places: dict[str, int] = {}
    steps = [(item, True) for item in _items(taken, SOURCES)]
    steps.append((own, False))
    steps += [(item, False) for item in _items(taken, OVERRIDES)]
    for item, first in steps:
        document = (
            item if isinstance(item, dict) else read_policy_document(item, sources)
        )
        statements = _statements(document)
        if statements is None:
            return None
        if first and any(statement.get("Sid") in places for statement in statements):
            # The provider refuses a name that two of the sources have.
            return None
        for statement in statements:
            sid = statement.get("Sid")
            if sid and sid in places:
                merged[places[sid]] = statement
                continue
            if sid:
                places[sid] = len(merged)
            merged.append(statement)
        if len(merged) > MAX_STATEMENTS:
            return None
    return {"Statement": merged}


def _items(taken: dict[str, list | None], argument: str) -> list:
    """The documents of an argument. One that is not known is no document."""
    items = taken.get(argument, [])
    return [None] if items is None else items


def _statements(document: dict | None) -> list[dict] | None:
    """The statements of a document, where it is known which of them another
    document replaces."""
    if document is None or "Statement" not in document:
        return None
    statements = document["Statement"]
    statements = statements if isinstance(statements, list) else [statements]
    names = set()
    for statement in statements:
        if not isinstance(statement, dict) or not statement.keys() <= ELEMENTS:
            return None
        sid = statement.get("Sid") or ""
        if not isinstance(sid, str) or "${" in sid or "%{" in sid or sid in names:
            return None
        if sid:
            names.add(sid)
    return statements
