"""Policy documents that a plan does not know until apply.

A document that takes the ARN of a resource that the same plan creates is
unknown as a whole, and the plan lists only what it refers to. The files that
the plan was made from hold the document. It is read from them, and each value
in it from the plan: a variable, an attribute, what a data source found. An
attribute that is unknown as well stays a reference to its resource, such as
${aws_s3_bucket.ledger.arn}, by the address that the plan has for it.

A plan does not mark every document with a sensitive value as sensitive: one
from an aws_iam_policy_document data source is not. So a document that reaches
a sensitive value on the way is not read at all.
"""

import json
import re
from collections.abc import Mapping
from typing import Any

from boundarydiff.parsers.gap_content import ASIDE, digest
from boundarydiff.parsers.iam_policy import (
    HEREDOC,
    JSONENCODE,
    data_policy_document,
)
from boundarydiff.parsers.plan_references import Module
from boundarydiff.parsers.terraform import _parse_hcl_object
from boundarydiff.parsers.terraform_configuration import PlanConfiguration

NAME = r"[A-Za-z_][A-Za-z0-9_-]*"
INDEX = r'\[\s*(?:[0-9]+|"(?:[^"\\]|\\.)*"|each\.key|count\.index)\s*\]'
STEP = re.compile(rf"\.({NAME})|({INDEX})", re.S)
REFERENCE = re.compile(rf"\s*({NAME})((?:\.{NAME}|{INDEX})+)\s*", re.S)
WHOLE = re.compile(r"\$\{([^{}]*)\}", re.S)
# The parts of a template: an escaped start, an expression, and a start that
# belongs to a directive or to an expression with braces of its own.
PART = re.compile(r"\$\$\{|%%\{|\$\{([^{}]*)\}|\$\{|%\{", re.S)
MARKING = re.compile(r"\b(?:non)?sensitive\s*\(")
# Stands for text that stays in the document as it is written, while the
# document is put together. A quote in it would end the JSON text around it.
KEPT = re.compile("\ue000([0-9]{1,9})\ue000")
POLICY_DOCUMENT = "aws_iam_policy_document"
RENDERED = ("json", "minified_json")

# What reading one document may cost, in values and characters. AWS takes
# 20480 characters at most. Locals that repeat each other grow without end.
MAX_COST = 200_000

UNRESOLVED = object()
# The attributes of a resource or a data source, and what is sensitive in them.
Known = tuple[dict, Any, tuple]


class _Withheld(Exception):
    """The document holds a sensitive value, or costs too much to read."""


def marked(mask: Any) -> bool:
    """Whether a mask of a plan marks any part of a value."""
    if isinstance(mask, dict):
        return any(marked(item) for item in mask.values())
    if isinstance(mask, list):
        return any(marked(item) for item in mask)
    return mask is not False and mask is not None


def part_of(mask: Any, name: str) -> Any:
    return mask.get(name) if isinstance(mask, dict) else mask


def _entries(blocks: list[dict], name: str) -> list:
    return [block[name] for block in blocks if name in block]


def _at(value: Any, steps: list) -> Any:
    """What a value holds at a path of keys and positions."""
    for step in steps:
        if isinstance(value, dict) and isinstance(step, str) and step in value:
            value = value[step]
        elif isinstance(value, list) and type(step) is int and step < len(value):
            value = value[step]
        else:
            return UNRESOLVED
    return value


class PlanDocuments:
    """The documents that the files of a plan hold."""

    def __init__(
        self,
        configuration: PlanConfiguration,
        variables: Any,
        known: Mapping[str, Known],
        sources: Mapping[str, Any],
    ) -> None:
        """variables holds the values of the root module. known holds, by the
        address of each planned resource and of each data source that was
        read, its values, what is unknown in them and what is sensitive.
        sources holds what is sensitive in a data source that is not read
        before apply.
        """
        self.configuration = configuration
        self.variables = variables if isinstance(variables, dict) else {}
        self.known = known
        self.sources = sources

    def document(
        self, module: Module, resource_type: str, name: str, key: str, argument: str
    ) -> tuple[str, bool] | None:
        """The JSON text of an argument, and whether all of it was resolved.

        key is that of the instance as its address writes it. None where the
        files do not show a document, or show one that is sensitive.
        """
        bodies = self.configuration.bodies(module.calls, resource_type, name)
        if len(bodies) != 1 or argument not in bodies[0]:
            return None
        return self._read(bodies[0][argument], module, key)

    def blocks(
        self, module: Module, resource_type: str, name: str, key: str, block: str
    ) -> dict[str, tuple[str, bool]]:
        """The policy of each block of a resource, by the name of the block."""
        bodies = self.configuration.bodies(module.calls, resource_type, name)
        if len(bodies) != 1:
            return {}
        listed = bodies[0].get(block)
        found: dict[str, tuple[str, bool] | None] = {}
        for entry in listed if isinstance(listed, list) else [listed]:
            if not isinstance(entry, dict):
                continue
            label = self._value(entry.get("name"), module, key)
            if isinstance(label, str):
                # Two of one name are not told apart.
                read = self._read(entry.get("policy"), module, key)
                found[label] = None if label in found else read
        return {label: read for label, read in found.items() if read}

    def _value(self, value: Any, module: Module, key: str) -> Any:
        """A value with everything in it resolved, or None."""
        reader = _Reader(self)
        try:
            found = reader.value(value, module, key)
        except (_Withheld, RecursionError):
            return None
        return found if reader.complete else None

    def _read(self, value: Any, module: Module, key: str) -> tuple[str, bool] | None:
        reader = _Reader(self)
        try:
            text = reader.value(value, module, key)
            document = json.loads(text) if isinstance(text, str) else None
            if not isinstance(document, (dict, list)):
                return None
            return json.dumps(reader.restored(document)), reader.complete
        except (_Withheld, RecursionError, json.JSONDecodeError):
            return None


class _Reader:
    """Reads one document. complete is then whether all of it was resolved:
    what was not is left in it as it is written."""

    def __init__(self, documents: PlanDocuments) -> None:
        self.of = documents
        self.files = documents.configuration
        self.complete = True
        self.cost = MAX_COST
        self.kept: list[str] = []
        # What is being resolved, to notice a circle.
        self.active: set[tuple[str, ...]] = set()

    def spend(self, cost: int) -> None:
        self.cost -= cost
        if self.cost < 0:
            raise _Withheld

    def keep(self, text: str) -> str:
        self.kept.append(text)
        return f"\ue000{len(self.kept) - 1}\ue000"

    def restored(self, value: Any) -> Any:
        """A value with the text that was kept in its place."""
        if isinstance(value, list):
            return [self.restored(item) for item in value]
        if isinstance(value, dict):
            return {
                self.restored(name): self.restored(item) for name, item in value.items()
            }
        if not isinstance(value, str):
            return value
        return KEPT.sub(
            lambda match: (
                self.kept[int(match[1])]
                if int(match[1]) < len(self.kept)
                else match.group()
            ),
            value,
        )

    def value(self, value: Any, module: Module, key: str) -> Any:
        self.spend(1)
        if isinstance(value, list):
            return [self.value(item, module, key) for item in value]
        if isinstance(value, dict):
            return {
                self.template(name, module, key): self.value(item, module, key)
                for name, item in value.items()
            }
        return self.text(value, module, key) if isinstance(value, str) else value

    def text(self, text: str, module: Module, key: str) -> Any:
        if heredoc := HEREDOC.fullmatch(text.replace("\r\n", "\n").strip()):
            text = heredoc.group(2)
        if encoded := JSONENCODE.fullmatch(text):
            self.spend(len(text))
            parsed = _parse_hcl_object(encoded.group(1))
            if parsed is None:
                return self.unread(text)
            return json.dumps(self.value(parsed, module, key))
        if whole := WHOLE.fullmatch(text):
            found = self.expression(whole.group(1), module, key)
            return self.unread(text) if found is UNRESOLVED else found
        return self.template(text, module, key)

    def unread(self, text: str) -> str:
        """Leave a part as it is written."""
        if MARKING.search(text):
            # The text can hold the value that it marks.
            raise _Withheld
        self.complete = False
        return self.keep(text)

    def template(self, text: str, module: Module, key: str) -> str:
        def replaced(part: re.Match) -> str:
            if part.group() in ("$${", "%%{"):
                return part.group()[1:]
            if part.group(1) is None:
                return self.unread(part.group())
            found = self.expression(part.group(1), module, key)
            if isinstance(found, str):
                self.spend(len(found))
                return found
            if isinstance(found, (bool, int, float)):
                return json.dumps(found)
            return self.unread(part.group())

        self.spend(len(text))
        if MARKING.search(text):
            raise _Withheld
        return PART.sub(replaced, text)

    def expression(self, text: str, module: Module, key: str) -> Any:
        """The value of an expression that is one reference."""
        self.spend(1)
        match = REFERENCE.fullmatch(text)
        if match is None:
            return UNRESOLVED
        own = json.loads(key[1:-1]) if key else None
        # Each step, and whether it is one in brackets.
        steps: list[tuple[Any, bool]] = []
        for step in STEP.finditer(match.group(2)):
            if step.group(1):
                steps.append((step.group(1), False))
                continue
            index = step.group(2)[1:-1].strip()
            if index in ("each.key", "count.index"):
                if not isinstance(own, str if index == "each.key" else int):
                    return UNRESOLVED
                steps.append((own, True))
            else:
                steps.append((json.loads(index), True))
        head = match.group(1)
        if head in ("each", "count"):
            wanted = ("key", str) if head == "each" else ("index", int)
            fits = steps == [(wanted[0], False)] and isinstance(own, wanted[1])
            return own if fits else UNRESOLVED
        if head == "data":
            return self.data(steps, module)
        if head == "module":
            return self.output(steps, module)
        name, *rest = steps
        path = [step for step, _ in rest]
        if head in ("var", "local"):
            place = (module.address, head, name[0])
            if place in self.active:
                return UNRESOLVED
            self.active.add(place)
            find = self.variable if head == "var" else self.local
            found = find(name[0], module)
            self.active.discard(place)
            return found if found is UNRESOLVED else _at(found, path)
        return self.attribute(module.inside(head), steps)

    def declared(self, module: Module, kind: str, name: str) -> tuple[list, bool]:
        """Every block of a variable or an output in the files, and whether
        the files or the plan mark it as sensitive."""
        blocks = _entries(self.files.blocks(module.calls, kind), name)
        planned = (module.written or {}).get(f"{kind}s")
        planned = planned.get(name) if isinstance(planned, dict) else None
        settings = [block for block in [*blocks, planned] if isinstance(block, dict)]
        sensitive = any(
            block.get("sensitive") not in (None, False) for block in settings
        )
        return blocks, sensitive

    def variable(self, name: str, module: Module) -> Any:
        blocks, sensitive = self.declared(module, "variable", name)
        if sensitive:
            raise _Withheld
        if module.parent is None:
            given = self.of.variables.get(name)
            # One that is declared nowhere could be sensitive.
            known = blocks and isinstance(given, dict) and "value" in given
            return given["value"] if known else UNRESOLVED
        calls = _entries(
            self.files.blocks(module.parent.calls, "module"),
            (module.calls or ("",))[-1],
        )
        if len(calls) != 1 or not isinstance(calls[0], dict):
            return UNRESOLVED
        if name in calls[0]:
            return self.value(calls[0][name], module.parent, module.key)
        planned = _at(module.written, ["variables", name, "default"])
        return planned

    def local(self, name: str, module: Module) -> Any:
        found = _entries(self.files.blocks(module.calls, "locals"), name)
        return self.value(found[0], module, "") if len(found) == 1 else UNRESOLVED

    def output(self, steps: list[tuple[Any, bool]], module: Module) -> Any:
        """An output of a module that this one calls."""
        call, *rest = steps
        key = f"[{json.dumps(rest.pop(0)[0])}]" if rest and rest[0][1] else ""
        if not rest:
            return UNRESOLVED
        child = module.child(module.inside(f"module.{call[0]}{key}"))
        name = rest.pop(0)[0]
        blocks, sensitive = self.declared(child, "output", name)
        if sensitive:
            raise _Withheld
        place = (child.address, "output", name)
        if len(blocks) != 1 or place in self.active:
            return UNRESOLVED
        self.active.add(place)
        found = self.value(_at(blocks[0], ["value"]), child, "")
        self.active.discard(place)
        return found if found is UNRESOLVED else _at(found, [step for step, _ in rest])

    def data(self, steps: list[tuple[Any, bool]], module: Module) -> Any:
        """An attribute of a data source."""
        kind, *rest = steps
        found = self.attribute(module.inside(f"data.{kind[0]}"), rest)
        if found is not UNRESOLVED or kind[0] != POLICY_DOCUMENT:
            return found
        # One that is read during apply. Its arguments are in the files.
        name, *rest = rest or [("", False)]
        key = f"[{json.dumps(rest.pop(0)[0])}]" if rest and rest[0][1] else ""
        if [step for step, _ in rest] not in [[attribute] for attribute in RENDERED]:
            return UNRESOLVED
        address = module.inside(f"data.{kind[0]}.{name[0]}{key}")
        if marked(self.of.sources.get(address)):
            raise _Withheld
        bodies = _entries(
            _entries(self.files.blocks(module.calls, "data"), POLICY_DOCUMENT), name[0]
        )
        document = data_policy_document(bodies[0]) if len(bodies) == 1 else None
        if document is None:
            return UNRESOLVED
        return json.dumps(self.value(document, module, key))

    def attribute(self, start: str, steps: list[tuple[Any, bool]]) -> Any:
        """An attribute of a resource of the plan, or of what it read."""
        if not steps:
            return UNRESOLVED
        name, *rest = steps
        key = f"[{json.dumps(rest.pop(0)[0])}]" if rest and rest[0][1] else ""
        address = f"{start}.{name[0]}{key}"
        if not rest or address not in self.of.known:
            return UNRESOLVED
        values, unknown, sensitive = self.of.known[address]
        attribute = rest[0][0]
        if any(marked(part_of(mask, attribute)) for mask in sensitive):
            raise _Withheld
        if marked(part_of(unknown, attribute)):
            if len(rest) == 1 and part_of(unknown, attribute) is True:
                return self.keep(f"${{{address}.{attribute}}}")
            return UNRESOLVED
        return _at(values, [step for step, _ in rest])


# Stands for a sensitive value.
WITHHELD = "sensitive"


def planned_content(
    values: Any, expressions: dict | None, unknown: Any, sensitive: list
) -> str:
    """The digest of what a plan says of a resource.

    Only what the configuration writes counts, where the plan holds it: the
    provider fills in the rest. A value that is not known is told by what its
    expression refers to. One that is sensitive is left out, because the
    digest of a short secret can be guessed.
    """

    held = values if isinstance(values, dict) else {}
    names = held.keys() if expressions is None else expressions.keys()
    return digest(
        {
            name: (
                WITHHELD
                if any(marked(part_of(mask, name)) for mask in sensitive)
                else [
                    held.get(name),
                    (
                        (expressions or {}).get(name)
                        if marked(part_of(unknown, name))
                        else None
                    ),
                ]
            )
            for name in names
            if name not in ASIDE
        }
    )
