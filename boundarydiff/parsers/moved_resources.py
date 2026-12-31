"""Resources that Terraform moves to another address.

The ID of a node holds the label of its resource, so a resource that only
gets another label is another node. A moved block, or the previous address in
a plan, says which node it was before. The comparison uses that only where the
base has the old node and the head no longer does.
"""

import posixpath
import re
from collections.abc import Callable, Iterable, Mapping
from typing import Any, NamedTuple

from boundarydiff.model.boundary import Moved, Node
from boundarydiff.parsers.iam_policy import own_policy_name

KEY = r'(?:\[(?:\d+|"(?:[^"\\]|\\.)*")\])?'
ADDRESS = re.compile(
    rf"(?P<modules>(?:module\.[\w-]+{KEY}\.)*)"
    rf"(?P<type>[\w-]+)\.(?P<label>[\w-]+)(?P<key>{KEY})",
    re.ASCII,
)
CALL = re.compile(rf"module\.([\w-]+)({KEY})\.", re.ASCII)
INLINE = "boundary:iam_policy_inline:"
POLICY = "boundary:iam_policy:"


class Place(NamedTuple):
    """A resource of the source: its directory, its type, and its label."""

    scope: str
    resource_type: str
    label: str


def former_id(node_id: str, resource_type: str, new: str, old: str) -> str:
    """The ID that a node of a resource had under another label, or "".

    "" is for a node whose ID does not hold the label of the resource.
    """
    if resource_type == "aws_iam_policy":
        if node_id == POLICY + own_policy_name(new):
            return POLICY + own_policy_name(old)
        return ""
    if resource_type == "aws_iam_role" and node_id.startswith(f"{INLINE}{new}:"):
        return f"{INLINE}{old}{node_id[len(INLINE) + len(new):]}"
    if node_id.endswith(f":{new}"):
        return node_id[: -len(new)] + old
    return ""


def _entries(value: Any) -> list[dict]:
    listed = value if isinstance(value, list) else [value]
    return [item for item in listed if isinstance(item, dict)]


class MovedBlocks:
    """The moved blocks of the source, by the resource that each leads to."""

    def __init__(self, modules: Mapping[str, list[tuple[str, dict]]]) -> None:
        self._calls: dict[tuple[str, str], str] = {}
        # What still has a block is not moved, also when it has no instance.
        self._present: set[Place] = set()
        for scope, parsed in modules.items():
            for _, content in parsed:
                self._read(scope, content)
        # Where each resource goes, with the two addresses as written.
        found: dict[Place, set[tuple[Place, str, str]]] = {}
        for scope, parsed in modules.items():
            for _, content in parsed:
                for block in _entries(content.get("moved")):
                    before = self._place(scope, block.get("from"))
                    after = self._place(scope, block.get("to"))
                    if before and after and before[0][1] == after[0][1]:
                        found.setdefault(before[0], set()).add(
                            (after[0], before[1], after[1])
                        )
        self._origins: dict[Place, list[tuple[Place, str]]] = {}
        self._names: dict[Place, str] = {}
        for before, targets in found.items():
            if before in self._present or len({place for place, *_ in targets}) > 1:
                # It is still there, or nothing says which one it became.
                continue
            for after, old, new in sorted(targets)[:1]:
                self._origins.setdefault(after, []).append((before, old))
                self._names.setdefault(after, new)

    def _read(self, scope: str, content: dict) -> None:
        for entry in _entries(content.get("module")):
            for name, body in entry.items():
                source = body.get("source") if isinstance(body, dict) else None
                if isinstance(source, str) and source.startswith(("./", "../")):
                    called = posixpath.normpath(posixpath.join(scope, source))
                    self._calls[scope, name] = "" if called == "." else called
        for entry in _entries(content.get("resource")):
            for resource_type, resources in entry.items():
                for label in resources if isinstance(resources, dict) else ():
                    self._present.add(Place(scope, resource_type, label))

    def _place(self, scope: str, written: Any) -> tuple[Place, str] | None:
        if not isinstance(written, str):
            return None
        if written.startswith("${") and written.endswith("}"):
            written = written[2:-1]
        match = ADDRESS.fullmatch(written.strip())
        if match is None:
            return None
        for name, _ in CALL.findall(match["modules"]):
            called = self._calls.get((scope, name))
            if called is None:
                return None
            scope = called
        # The nodes of the source have no instances.
        modules = CALL.sub(r"module.\1.", match["modules"])
        address = f"{match['type']}.{match['label']}"
        return Place(scope, match["type"], match["label"]), modules + address

    def of(
        self,
        declared: Mapping[str, Iterable[tuple[str, str]]],
        scoped: Callable[[str, str], str],
    ) -> list[Moved]:
        """What the nodes of the scan were before. declared has the file and
        the address of what declares each."""
        result = set()
        for node_id, records in declared.items():
            for file, address in records:
                resource_type, _, label = address.partition(".")
                place = Place(posixpath.dirname(file), resource_type, label)
                if place not in self._origins:
                    continue
                new = scoped(place.scope, label)
                for before, written in self._before(place):
                    old = scoped(before.scope, before.label)
                    former = former_id(node_id, resource_type, new, old)
                    if former:
                        result.add(Moved(former, node_id, written, self._names[place]))
        return sorted(result)

    def _before(self, place: Place) -> list[tuple[Place, str]]:
        """Every place that leads to this one, over several blocks."""
        found: dict[Place, str] = {}
        waiting = [place]
        while waiting:
            for before, written in self._origins.get(waiting.pop(), ()):
                if before not in found:
                    found[before] = written
                    waiting.append(before)
        return list(found.items())


def moved_in_plan(
    records: Iterable[dict], types: Mapping[str, str], nodes: Iterable[Node]
) -> list[Moved]:
    """What the nodes of a plan were before. types has the type of each
    planned resource by its address."""
    previous = {}
    for record in records:
        address, before = record.get("address"), record.get("previous_address")
        if record.get("deposed") is not None or not isinstance(before, str):
            continue
        match = ADDRESS.fullmatch(before)
        if match and before not in types and match["type"] == types.get(address):
            bare = not match["modules"] and not match["key"]
            previous[address] = before, match["label"] if bare else before
    result = set()
    for node in nodes if previous else ():
        for address in {item.resource_name for item in node.evidence} & set(previous):
            before, old = previous[address]
            resource_type = types[address]
            match = re.fullmatch(rf"{re.escape(resource_type)}\.([\w-]+)", address)
            new = match[1] if match else address
            former = former_id(node.id, resource_type, new, old)
            if former:
                result.add(Moved(former, node.id, before, address))
    return sorted(result)
