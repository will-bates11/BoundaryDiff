"""A digest of what stands behind a coverage gap.

A gap says that something was not evaluated, and two scans with the same gap
say nothing about what changed there. So a gap records a digest of the source
of its resource, of the names in it, and of the files that it reads. A digest
shows that something is different and nothing of what it is.
"""

import hashlib
import json
import posixpath
import re
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from boundarydiff.parsers.plain import plain

# What decides nothing about access. It changes often.
ASIDE = frozenset(
    {"depends_on", "description", "lifecycle", "tags", "tags_all", "timeouts"}
)
NAME = re.compile(
    r"(?<![\w.-])(?:(?:local|module|var)\.[\w-]+|data\.[\w-]+\.[\w-]+)", re.ASCII
)
# A function that reads a file whose path is written out.
FILE = re.compile(
    r"\b(?:file\w*|templatefile)\(\s*\"((?:\$\{path\.module\}/)?[^\"$%\\]+)\""
)
MODULE_PATH = "${path.module}/"
MODULES = "module"


def digest(content: Any) -> str:
    try:
        text = json.dumps(_compact(plain(content)), sort_keys=True)
    except ValueError:
        # Nested too deeply. It has one digest, so that a change to it shows.
        text = "unreadable"
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def _entries(value: Any) -> list:
    return value if isinstance(value, list) else [value]


def _texts(value: Any) -> Iterable[str]:
    """Every string in a value, the keys included."""
    waiting = [value]
    while waiting:
        item = waiting.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, dict):
            waiting += [*item, *item.values()]
        elif isinstance(item, list):
            waiting += item


def _compact(value: Any) -> Any:
    """A value without the white space of its strings, so that another layout
    of an expression or a document is no change."""
    if isinstance(value, str):
        return "".join(value.split())
    if isinstance(value, dict):
        return {_compact(key): _compact(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_compact(item) for item in value]
    return value


class Sources:
    """The declarations of every directory of a scan, and what they read.

    read_file gives the text of a file of the scan by its path, or None for
    one that is not to be read.
    """

    def __init__(
        self,
        modules: Mapping[str, Iterable[tuple[str, dict]]],
        read_file: Callable[[str], str | None],
    ) -> None:
        self._read_file = read_file
        self._files: dict[str, str] = {}
        self._digests: dict[tuple[str, str], str] = {}
        # (directory, names) -> the digest of everything that they lead to.
        self._reached: dict[tuple[str, frozenset[str]], str] = {}
        # (directory, name) -> the digest of its declarations alone, and the
        # names in them.
        self._names: dict[tuple[str, str], tuple[str, frozenset[str]]] = {}
        # (directory, name) -> the declarations of a name, and
        # (file, address) -> those of a resource.
        self._named: dict[tuple[str, str], list] = {}
        self._resources: dict[tuple[str, str], list] = {}
        for scope, parsed in modules.items():
            for file, content in parsed:
                self._add(scope, file, content)

    def _add(self, scope: str, file: str, content: dict) -> None:
        def blocks(kind: str) -> Iterable[tuple[str, Any]]:
            for entry in _entries(content.get(kind)):
                if isinstance(entry, dict):
                    yield from entry.items()

        for prefix, kind in (("local", "locals"), ("var", "variable")):
            for name, body in blocks(kind):
                self._named.setdefault((scope, f"{prefix}.{name}"), []).append(body)
        for name, body in blocks(MODULES):
            self._named.setdefault((scope, f"module.{name}"), []).append(body)
            self._resources.setdefault((file, MODULES), []).append({name: body})
        for prefix, kind, target in (
            ("data.", "data", scope),
            ("", "resource", file),
        ):
            held = self._named if prefix else self._resources
            for resource_type, bodies in blocks(kind):
                if isinstance(bodies, dict):
                    for name, body in bodies.items():
                        key = target, f"{prefix}{resource_type}.{name}"
                        held.setdefault(key, []).append(body)

    def content(self, file: str, address: str) -> str:
        """The digest of a resource of a file, or of all of its modules. "" for
        one that the file does not declare."""
        bodies = self._resources.get((file, address))
        if not bodies:
            return ""
        key = file, address
        if key not in self._digests:
            self._digests[key] = self._digest(posixpath.dirname(file), bodies)
        return self._digests[key]

    def _digest(self, scope: str, bodies: list) -> str:
        """The digest of some declarations with everything that they lead to.

        What is reached is a set, so that names which refer to each other, as
        modules may, give the same digest from wherever they are entered.
        """
        own, named = self._own(scope, bodies)
        if (scope, named) not in self._reached:
            self._reached[scope, named] = self._reach(scope, named)
        return digest([own, self._reached[scope, named]])

    def _reach(self, scope: str, named: frozenset[str]) -> str:
        reached: dict[str, str] = {}
        waiting = set(named)
        while waiting:
            name = waiting.pop()
            key = scope, name
            if key not in self._names:
                self._names[key] = self._own(scope, self._named.get(key, []))
            reached[name], names = self._names[key]
            waiting |= names - reached.keys()
        return digest(reached)

    def _own(self, scope: str, bodies: list) -> tuple[str, frozenset[str]]:
        """The digest of declarations with the files that they read, and the
        names in them."""
        kept = [
            (
                {name: value for name, value in body.items() if name not in ASIDE}
                if isinstance(body, dict)
                else body
            )
            for body in bodies
        ]
        names: set[str] = set()
        files: dict[str, str] = {}
        for text in _texts(kept):
            names.update(NAME.findall(text))
            for path in FILE.findall(text):
                files[path] = self._file(scope, path)
        return digest([kept, files]), frozenset(names)

    def _file(self, scope: str, written: str) -> str:
        path = posixpath.normpath(
            posixpath.join(scope, written.removeprefix(MODULE_PATH))
        )
        if path not in self._files:
            text = self._read_file(path)
            self._files[path] = "" if text is None else digest(text)
        return self._files[path]
