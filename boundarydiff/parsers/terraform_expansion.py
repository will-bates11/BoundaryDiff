"""What a simple Terraform expression is worth, as far as the source says.

The count or for_each of a resource decides whether it exists, and it often
stands behind a local or a variable. This works out the expressions that such
conditions are written with: literals, locals, the defaults of variables,
comparisons, conditionals, and a few functions of collections. Everything else
is UNKNOWN, which is no value and never equal to one. A resource that has no
instance is then left out, and one that may have none says so.

The default of a variable is what the source says and not what is applied, so
each value carries whether it is certain, which is without a default.
"""

import operator
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from boundarydiff.model.boundary import Edge, Node, NodeType

UNKNOWN = type("Unknown", (), {"__repr__": lambda self: "UNKNOWN"})()
WHOLE = re.compile(r"\s*\$\{(.*)\}\s*", re.S)
TOKEN = re.compile(
    r"\s*(?:(?P<number>\d+(?:\.\d+)?)(?![\w.])"
    r'|"(?P<text>[^"\\$%]*)"'
    r"|(?P<name>[A-Za-z_][\w-]*)"
    r"|(?P<sign>==|!=|>=|<=|&&|\|\||[!<>?:()\[\]{},.=*]))"
)
# An expression with more parts, or with more of them in each other, is not
# worked out. Both are up to whoever wrote the file.
MAX_TOKENS = 1000
MAX_DEPTH = 40
CONSTANTS = {"true": True, "false": False, "null": None}
COMPARISONS: dict[str, Callable[[Any, Any], bool]] = {
    ">": operator.gt,
    ">=": operator.ge,
    "<": operator.lt,
    "<=": operator.le,
}


class _NotRead(Exception):
    """The text is not an expression that is read here."""


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _truth(value: Any) -> Any:
    """A condition as Terraform converts it."""
    if isinstance(value, bool):
        return value
    return (
        {"true": True, "false": False}.get(value, UNKNOWN)
        if isinstance(value, str)
        else UNKNOWN
    )


def _equal(left: Any, right: Any) -> Any:
    if left is UNKNOWN or right is UNKNOWN:
        return UNKNOWN
    if left is None or right is None:
        return left is right
    if isinstance(left, (list, dict)) or isinstance(right, (list, dict)):
        # What a collection holds can be an expression of its own.
        return UNKNOWN
    if _is_number(left) and _is_number(right):
        return left == right
    return type(left) is type(right) and left == right


def _unique(value: list) -> Any:
    if any(isinstance(item, (list, dict)) or item is UNKNOWN for item in value):
        # Two of them can be equal, and none of them can be nothing.
        return UNKNOWN if len(value) > 1 else value
    return list(dict.fromkeys(value))


def _called(name: str, arguments: list) -> Any:
    if len(arguments) != 1:
        return UNKNOWN
    (value,) = arguments
    if name == "length" and isinstance(value, (str, list, dict)):
        return len(value)
    if name == "toset" and isinstance(value, list):
        return _unique(value)
    if (name == "tolist" and isinstance(value, list)) or (
        name == "tomap" and isinstance(value, dict)
    ):
        return value
    if name == "keys" and isinstance(value, dict):
        return list(value)
    if name == "values" and isinstance(value, dict):
        return list(value.values())
    return UNKNOWN


class Values:
    """The locals and the variables of one directory."""

    def __init__(self, contents: Iterable[dict]) -> None:
        self._declared: dict[tuple[str, str], Any] = {}
        # Name -> its value, and whether it is certain.
        self._known: dict[tuple[str, str], tuple[Any, bool]] = {}
        self._depth = 0
        for content in contents:
            for block in _entries(content.get("locals")):
                for name, value in block.items():
                    self._declare("local", name, value)
            for block in _entries(content.get("variable")):
                for name, body in block.items():
                    stated = isinstance(body, dict) and "default" in body
                    self._declare("var", name, body["default"] if stated else UNKNOWN)

    def _declare(self, kind: str, name: str, value: Any) -> None:
        key = kind, name
        if key in self._declared and self._declared[key] != value:
            value = UNKNOWN
        self._declared[key] = value

    def of(self, written: Any) -> tuple[Any, bool]:
        """The value of an argument as the parser returns it, and whether it
        is certain. UNKNOWN where the source does not say it."""
        if not isinstance(written, str) or "${" not in written and "%{" not in written:
            return written, True
        whole = WHOLE.fullmatch(written)
        if whole is None:
            return UNKNOWN, True
        try:
            reader = _Reader(self, whole.group(1), self._depth)
            return reader.whole(), reader.certain
        except _NotRead:
            return UNKNOWN, True

    def named(self, kind: str, name: str, depth: int) -> tuple[Any, bool]:
        key = kind, name
        if key not in self._known:
            # A name that is reached again while it is worked out has no value.
            self._known[key] = UNKNOWN, True
            before, self._depth = self._depth, depth + 1
            value, certain = self.of(self._declared.get(key, UNKNOWN))
            self._depth = before
            self._known[key] = value, certain and kind == "local"
        return self._known[key]


def _entries(blocks: Any) -> list[dict]:
    listed = blocks if isinstance(blocks, list) else [blocks]
    return [block for block in listed if isinstance(block, dict)]


class _Reader:
    """Reads one expression, from the weakest operator to the strongest."""

    def __init__(self, values: Values, text: str, depth: int) -> None:
        self.values = values
        self.depth = depth
        self.certain = True
        self.tokens: list[tuple[str, str]] = []
        self.place = 0
        end = len(text.rstrip())
        position = 0
        while position < end:
            token = TOKEN.match(text, position)
            if token is None or len(self.tokens) == MAX_TOKENS:
                raise _NotRead
            self.tokens.append((token.lastgroup, token.group(token.lastgroup)))
            position = token.end()

    def whole(self) -> Any:
        value = self.expression()
        if self.place != len(self.tokens):
            raise _NotRead
        return value

    def next_is(self, *signs: str) -> str:
        """The sign that comes next, when it is one of these."""
        if self.place < len(self.tokens):
            kind, text = self.tokens[self.place]
            if kind == "sign" and text in signs:
                self.place += 1
                return text
        return ""

    def expect(self, sign: str) -> None:
        if not self.next_is(sign):
            raise _NotRead

    def expression(self) -> Any:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise _NotRead
        value = self.either()
        if self.next_is("?"):
            chosen = _truth(value)
            first = self.expression()
            self.expect(":")
            second = self.expression()
            if chosen is UNKNOWN:
                value = first if _equal(first, second) is True else UNKNOWN
            else:
                value = first if chosen else second
        self.depth -= 1
        return value

    def either(self) -> Any:
        value = self.both()
        while self.next_is("||"):
            sides = _truth(value), _truth(self.both())
            value = True if True in sides else UNKNOWN if UNKNOWN in sides else False
        return value

    def both(self) -> Any:
        value = self.equality()
        while self.next_is("&&"):
            sides = _truth(value), _truth(self.equality())
            value = False if False in sides else UNKNOWN if UNKNOWN in sides else True
        return value

    def equality(self) -> Any:
        value = self.comparison()
        while sign := self.next_is("==", "!="):
            equal = _equal(value, self.comparison())
            value = equal if equal is UNKNOWN else equal is (sign == "==")
        return value

    def comparison(self) -> Any:
        value = self.negation()
        while sign := self.next_is(*COMPARISONS):
            other = self.negation()
            numbers = _is_number(value) and _is_number(other)
            value = COMPARISONS[sign](value, other) if numbers else UNKNOWN
        return value

    def negation(self) -> Any:
        negated = 0
        while self.next_is("!"):
            negated += 1
        value = self.part()
        if negated:
            value = _truth(value)
            if value is not UNKNOWN and negated % 2:
                value = not value
        return value

    def part(self) -> Any:
        """A value with the attributes and elements that are taken of it."""
        value = self.start()
        while sign := self.next_is(".", "["):
            if self.next_is("*"):
                key = UNKNOWN
            elif sign == ".":
                key = self.name()
            else:
                key = self.expression()
            if sign == "[":
                self.expect("]")
            value = self.element(value, key)
        return value

    def element(self, value: Any, key: Any) -> Any:
        if isinstance(value, dict) and isinstance(key, str) and key in value:
            found = value[key]
        elif isinstance(value, list) and type(key) is int and key < len(value):
            found = value[key]
        else:
            return UNKNOWN
        return self.resolved(found)

    def resolved(self, written: Any) -> Any:
        """What a value within a collection stands for."""
        before, self.values._depth = self.values._depth, self.depth
        value, certain = self.values.of(written)
        self.values._depth = before
        self.certain = self.certain and certain
        return value

    def name(self) -> str:
        if self.place == len(self.tokens):
            raise _NotRead
        kind, text = self.tokens[self.place]
        if kind != "name":
            raise _NotRead
        self.place += 1
        return text

    def start(self) -> Any:
        if self.next_is("("):
            value = self.expression()
            self.expect(")")
            return value
        if self.next_is("["):
            return self.collection("]")
        if self.next_is("{"):
            return self.collection("}")
        if self.place == len(self.tokens):
            raise _NotRead
        kind, text = self.tokens[self.place]
        if kind == "sign":
            raise _NotRead
        self.place += 1
        if kind == "text":
            return text
        if kind == "number":
            return float(text) if "." in text else int(text)
        if text in CONSTANTS:
            return CONSTANTS[text]
        if self.next_is("("):
            return self.call(text)
        if text in ("var", "local"):
            self.expect(".")
            value, certain = self.values.named(text, self.name(), self.depth)
            self.certain = self.certain and certain
            return value
        return UNKNOWN

    def call(self, name: str) -> Any:
        arguments = []
        while not self.next_is(")"):
            arguments.append(self.expression())
            if not self.next_is(","):
                self.expect(")")
                break
        return _called(name, arguments)

    def collection(self, end: str) -> Any:
        listed: list = []
        entries: dict = {}
        while not self.next_is(end):
            value = self.key() if end == "}" else self.expression()
            if end == "}":
                if not self.next_is("=", ":"):
                    raise _NotRead
                entries[value] = self.expression()
            else:
                listed.append(value)
            if not self.next_is(","):
                self.expect(end)
                break
        return entries if end == "}" else listed

    def key(self) -> str:
        if self.place == len(self.tokens):
            raise _NotRead
        kind, text = self.tokens[self.place]
        if kind not in ("name", "text"):
            raise _NotRead
        self.place += 1
        return text


# What decides how many of a resource there are.
EXPANSIONS = ("count", "for_each")
OFF = "off by default"


@dataclass
class Instances:
    """The resources of a directory that may or may not be there."""

    # (file, label) -> the addresses that the default of a variable leaves out.
    # Evidence names a resource by its label, which two types can share.
    off: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    # (file, label) -> address -> what decides it, where that is not known.
    unknown: dict[tuple[str, str], dict[str, str]] = field(default_factory=dict)

    # The node that shows a resource without a node of its own, the address,
    # and what decides it.
    shown: list[tuple[str, str, str]] = field(default_factory=list)

    def _left_out(self, edge: Edge) -> tuple[set, list[set[str]]]:
        places = {(item.file, item.resource_name) for item in edge.evidence}
        return places, [self.off.get(place, set()) for place in places]

    def leaves_out(self, edge: Edge) -> bool:
        """Whether the default of a variable leaves out all that a
        relationship comes from."""
        _, left_out = self._left_out(edge)
        return bool(left_out) and all(left_out)

    def label(self, edges: Iterable[Edge], nodes: Mapping[str, Node]) -> None:
        """Say on a relationship that the default of a variable leaves out all
        that it comes from. It is another one once the default lets it in.

        This has to come before equal relationships are merged, so that one
        that is there is not taken for one that is not.
        """
        for edge in edges:
            places, left_out = self._left_out(edge)
            if self.leaves_out(edge):
                addresses = ", ".join(sorted(set().union(*left_out)))
                edge.reason = f"{edge.reason} ({OFF}: {addresses})"
                # It lets nothing through that a later rule could be within.
                edge.traffic = None
            owner = self._owner(edge, nodes)
            if owner is not None:
                self.shown.extend(
                    (owner.id, address, text)
                    for place in places
                    for address, text in self.unknown.get(place, {}).items()
                )

    def record(
        self, nodes: Mapping[str, Node], declarations: Iterable[tuple[str, str, str]]
    ) -> None:
        """Show on the nodes what decides whether the resources are there."""
        declared = set()
        shown = []
        for node_id, file, address in declarations:
            place = file, address.partition(".")[2]
            if place not in self.off and place not in self.unknown:
                continue
            declared.add(address)
            text = (
                OFF
                if address in self.off.get(place, ())
                else self.unknown.get(place, {}).get(address)
            )
            if text:
                shown.append((node_id, address, text))
        shown.extend(item for item in self.shown if item[1] not in declared)
        for node_id, address, text in shown:
            node = nodes.get(node_id)
            if node is not None:
                metadata = node.metadata or {}
                instances = {**metadata.get("instances", {}), address: text}
                node.metadata = {**metadata, "instances": instances}

    @staticmethod
    def _owner(edge: Edge, nodes: Mapping[str, Node]) -> Node | None:
        ends = [nodes.get(edge.from_node), nodes.get(edge.to_node)]
        kinds = [end.type if end else None for end in ends]
        if NodeType.DATASTORE in kinds:
            return ends[kinds.index(NodeType.DATASTORE)]
        return next(
            (end for end in ends if end and end.type is not NodeType.ENDPOINT), None
        )


def _is_left_out(argument: str, value: Any) -> bool:
    if argument == "count":
        return (_is_number(value) or isinstance(value, str)) and str(value) == "0"
    return isinstance(value, (list, dict)) and not value


def has_resources(content: dict) -> bool:
    """Whether the resources of a file have the shape that is read. The reader
    of resources reports another one."""
    entries = content.get("resource")
    return isinstance(entries, list) and all(
        isinstance(resources, dict)
        for entry in entries
        if isinstance(entry, dict)
        for resources in entry.values()
    )


def expand(
    parsed: list[tuple[str, dict]], values: Values
) -> tuple[list[tuple[str, dict]], Instances]:
    """The files of a directory without the resources that have no instance."""
    instances = Instances()
    kept = []
    for file, content in parsed:
        if not has_resources(content):
            kept.append((file, content))
            continue
        left = []
        for entry in content["resource"]:
            if not isinstance(entry, dict):
                left.append(entry)
                continue
            left.append(
                {
                    kind: {
                        label: body
                        for label, body in resources.items()
                        if _has_instance(
                            (file, label), f"{kind}.{label}", body, values, instances
                        )
                    }
                    for kind, resources in entry.items()
                }
            )
        kept.append((file, {**content, "resource": left}))
    return kept, instances


def _has_instance(
    place: tuple[str, str],
    address: str,
    body: Any,
    values: Values,
    instances: Instances,
) -> bool:
    for argument in EXPANSIONS:
        written = body.get(argument) if isinstance(body, dict) else None
        if written is None:
            continue
        value, certain = values.of(written)
        if value is UNKNOWN:
            instances.unknown.setdefault(place, {})[address] = f"{argument} = {written}"
        elif _is_left_out(argument, value):
            if certain:
                return False
            instances.off.setdefault(place, set()).add(address)
    return True
