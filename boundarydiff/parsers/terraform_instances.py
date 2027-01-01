"""The instances of a resource whose count or for_each is written out.

In source mode one block stands for all that a for_each makes of it, and what
differs between them is each.key, each.value, or count.index. Where the
collection is a literal, or a local that is one, those are known. They are
written in place of the references here, before the resources are read.

A resource of a type that is a relationship alone is then read once for each
instance. Any other type has one node for all of its instances, so nothing is
written into it unless there is one instance only.
"""

import re
from collections.abc import Iterable
from typing import Any

from boundarydiff.parsers.identity_bindings import TARGETS
from boundarydiff.parsers.terraform_expansion import (
    EXPANSIONS,
    UNKNOWN,
    WHOLE,
    Values,
    has_resources,
)

# Types without a node of their own. The settings of a bucket are not among
# them: whether a block applies to every instance of a bucket is decided by
# the for_each of both.
RELATIONSHIPS = frozenset(
    {
        *TARGETS,
        "aws_eks_pod_identity_association",
        "aws_iam_role_policy_attachment",
        "aws_security_group_rule",
        "aws_vpc_security_group_egress_rule",
        "aws_vpc_security_group_ingress_rule",
    }
)
# A block with more instances is not written out, and neither is one once the
# instances of a directory hold more text. Both are up to whoever wrote the
# files, and a short file can ask for a lot.
MAX_INSTANCES = 100
MAX_TEXT = 8 * 1024 * 1024
MAX_DEPTH = 100

REFERENCE = re.compile(r"(?<![\w.-])(?:each\.(?:key|value)|count\.index)(?![\w-])")
PART = re.compile(r'\.([A-Za-z_][\w-]*)|\[\s*(?:"([^"\\$%]*)"|(\d+))\s*\]')
SPACE = re.compile(r"\s*")
# What matters in a template, in one within quotes, and in an expression.
TEMPLATE = re.compile(r"\$\$\{|%%\{|[$%]\{")
QUOTED = re.compile(r'\$\$\{|%%\{|\\.|[$%]\{|"', re.S)
CODE = re.compile(rf'{REFERENCE.pattern}|["{{}}#]|<<|//|/\*')
# A reference that can be followed by another part of it.
PLAIN_REFERENCE = re.compile(
    r'[A-Za-z_][\w-]*(?:\.[A-Za-z_][\w-]*|\[(?:"[^"\\$%]*"|\d+)\])*'
)
# Text that says something else, or ends a string, once it is within another.
UNSAFE = re.compile(r'["\\\r\n]|[$%]\Z|\A\{')


class _TooMuch(Exception):
    """The instances hold more text than is written out."""


def _is_known(value: Any) -> bool:
    waiting = [value]
    while waiting:
        item = waiting.pop()
        if item is UNKNOWN:
            return False
        if isinstance(item, (list, dict)):
            waiting += item.values() if isinstance(item, dict) else item
    return True


def _as_text(value: Any) -> str | None:
    """A value as a template renders it. None for one that has no such form
    here, or that could read as something else."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str) and not UNSAFE.search(value):
        return value
    return None


def _as_code(value: Any) -> str | None:
    """A value as an expression writes it."""
    whole = WHOLE.fullmatch(value) if isinstance(value, str) else None
    if whole and "${" not in whole.group(1):
        inner = whole.group(1).strip()
        return inner if PLAIN_REFERENCE.fullmatch(inner) else f"({inner})"
    text = _as_text(value)
    return f'"{text}"' if isinstance(value, str) and text is not None else text


class _Writer:
    """Writes the values of instances into the bodies of resources."""

    def __init__(self, values: Values) -> None:
        self.values = values
        self.left = MAX_TEXT
        self.instance: dict[str, Any] = {}

    def body(self, body: dict, instance: dict[str, Any]) -> dict:
        self.instance = instance
        return self.value(body, 0)

    def value(self, value: Any, depth: int) -> Any:
        if depth > MAX_DEPTH:
            raise _TooMuch
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self.value(item, depth + 1) for item in value]
        if isinstance(value, dict):
            return {
                self.key(key): self.value(item, depth + 1)
                for key, item in value.items()
            }
        return value

    def key(self, key: Any) -> Any:
        written = self.text(key) if isinstance(key, str) else key
        return written if isinstance(written, str) else key

    def text(self, text: str) -> Any:
        written = self.replaced(text) if REFERENCE.search(text) else text
        if isinstance(written, str):
            self.left -= len(written)
            if self.left < 0:
                raise _TooMuch
            if written != text and WHOLE.fullmatch(written):
                value, certain = self.values.of(written)
                if certain and _is_known(value):
                    return value
        return written

    def found(self, text: str, start: int, end: int) -> tuple[Any, int]:
        """What a reference stands for with the parts that are taken of it,
        and where these end."""
        value = self.instance.get(text[start:end], UNKNOWN)
        while isinstance(value, (list, dict)):
            part = PART.match(text, end)
            if part is None:
                break
            name, quoted, index = part.groups()
            if index is None:
                key = quoted if name is None else name
                value = value.get(key, UNKNOWN) if isinstance(value, dict) else UNKNOWN
            else:
                inside = isinstance(value, list) and int(index) < len(value)
                value = value[int(index)] if inside else UNKNOWN
            end = part.end()
        return value, end

    def alone(self, text: str, start: int) -> tuple[Any, int]:
        """The value of an interpolation that is a reference and nothing else,
        and where it ends. start is behind its opening brace."""
        reference = REFERENCE.match(text, SPACE.match(text, start).end())
        if reference is None:
            return UNKNOWN, start
        value, end = self.found(text, *reference.span())
        end = SPACE.match(text, end).end()
        return (value, end + 1) if text[end : end + 1] == "}" else (UNKNOWN, start)

    def replaced(self, text: str) -> Any:
        if text.startswith("${"):
            value, end = self.alone(text, 2)
            if end == len(text) and _is_known(value):
                return value
        pieces = []
        copied = place = 0
        # Each part that is open, the innermost last, by what matters in it.
        inside = [TEMPLATE]
        while token := inside[-1].search(text, place):
            place = token.end()
            sign = token.group()
            written = None
            if inside[-1] is CODE:
                if sign == "}":
                    inside.pop()
                elif sign in ('"', "{"):
                    inside.append(QUOTED if sign == '"' else CODE)
                elif REFERENCE.fullmatch(sign):
                    value, end = self.found(text, *token.span())
                    written = _as_code(value)
                else:
                    # A comment or a heredoc, in which a quote opens nothing.
                    return text
            elif sign == '"':
                inside.pop()
            elif sign in ("${", "%{"):
                value, end = self.alone(text, place) if sign == "${" else (UNKNOWN, 0)
                written = _as_text(value)
                if written is None:
                    inside.append(CODE)
            if written is not None:
                pieces += [text[copied : token.start()], written]
                copied = place = end
        if len(inside) != 1:
            return text
        return "".join([*pieces, text[copied:]])


def _instances(body: Any, values: Values) -> list[dict[str, Any]]:
    """What the references of each instance stand for. None are listed where
    the source does not say for certain which instances there are."""
    given = [
        argument
        for argument in EXPANSIONS
        if isinstance(body, dict) and body.get(argument) is not None
    ]
    if len(given) != 1:
        return []
    value, certain = values.of(body[given[0]])
    if not certain:
        return []
    if given[0] == "count":
        if type(value) is not int or not 0 < value <= MAX_INSTANCES:
            return []
        return [{"count.index": index} for index in range(value)]
    if not isinstance(value, (list, dict)) or len(value) > MAX_INSTANCES:
        return []
    if isinstance(value, list):
        # A set, of which each element is its own key.
        if not all(isinstance(item, str) for item in value):
            return []
        return [{"each.key": item, "each.value": item} for item in value]
    return [{"each.key": str(key), "each.value": item} for key, item in value.items()]


def write_out(
    parsed: Iterable[tuple[str, dict]], values: Values
) -> list[tuple[str, dict]]:
    """The files of a directory with the values of the instances in place of
    the references to them."""
    writer = _Writer(values)
    result = []
    for file, content in parsed:
        if not has_resources(content):
            result.append((file, content))
            continue
        entries: list = []
        for entry in content["resource"]:
            if not isinstance(entry, dict):
                entries.append(entry)
                continue
            first: dict[str, dict] = {}
            more = []
            for kind, resources in entry.items():
                first[kind] = {}
                for label, body in resources.items():
                    bodies = _bodies(kind, body, values, writer)
                    first[kind][label] = bodies[0]
                    more += [{kind: {label: other}} for other in bodies[1:]]
            entries += [first, *more]
        result.append((file, {**content, "resource": entries}))
    return result


def _bodies(kind: str, body: Any, values: Values, writer: _Writer) -> list:
    instances = _instances(body, values)
    if not instances or (len(instances) > 1 and kind not in RELATIONSHIPS):
        return [body]
    try:
        return [writer.body(body, instance) for instance in instances]
    except _TooMuch:
        return [body]
