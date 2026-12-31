"""The configuration directory that a Terraform plan was made from.

A plan does not list a dynamic block: its configuration section leaves the
block out, and the planned values show the blocks that it generates. While
their number is unknown until apply, neither shows that the resource has any.
The files say so. A plan also does not show the entries of a list that is
unknown until apply, and only what the list refers to. The files say how many
entries it has. Nor does it show the text or the function around a reference
that is unknown until apply, which the files do. plan_documents reads from them the policy documents that the
plan does not know, and nothing else of them is used.
"""

import json
import os
import re
from pathlib import Path
from typing import Any

from boundarydiff.parsers.source import read_regular
from boundarydiff.parsers.terraform import SOURCE_ENDINGS, read_configuration
from boundarydiff.parsers.terraform_json import NotConfiguration

# Where terraform init records the directory of each module that it installs.
MANIFEST = ".terraform/modules/modules.json"
LOCAL_SOURCES = ("./", "../")
# One reference and nothing around it. An index is a literal, or a name such as
# each.key.
PLAIN = re.compile(
    r"\$\{\s*[A-Za-z_][\w-]*(?:\.[\w-]+|\[(?:[\w.-]+|\"[^\"\\$%]*\")\])*\s*\}", re.ASCII
)


def _listed(value: Any) -> list[Any]:
    """The blocks of one type, which are a list unless there is one."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _plain_directory(path: Path) -> Path | None:
    """The directory at a path, or None where there is none or a link leads
    to it, as in a source scan."""
    path = Path(os.path.normpath(path))
    return path if path.is_dir() and path.resolve() == path else None


class PlanConfiguration:
    """The files of a root module and of the modules that it calls."""

    def __init__(self, directory: Path) -> None:
        if not directory.is_dir():
            raise ValueError("Terraform configuration must be a directory")
        self.root = directory.resolve()
        # Module path -> its directory and files, or None if it is not found.
        self._modules: dict[tuple[str, ...], tuple[Path, list[dict]] | None] = {}
        self._installed: dict[str, Path] | None = None
        self._modules[()] = self._read(self.root)
        if self._modules[()] is None:
            raise ValueError(f"{directory} holds no Terraform configuration")

    def generates(
        self,
        modules: tuple[str, ...] | None,
        resource_type: str,
        name: str,
        block: str,
    ) -> bool | None:
        """Whether a dynamic block of a resource generates blocks of a type.

        modules holds the names of the module calls that lead to the
        resource. None where the files do not declare it, or its module is
        not found. A .tf file and the .tofu file that OpenTofu loads in its
        place both count, and so does an override file: one that generates
        the block is enough.
        """
        bodies = self.bodies(modules, resource_type, name)
        if not bodies:
            return None
        return any(
            isinstance(entry, dict) and block in entry
            for body in bodies
            for entry in _listed(body.get("dynamic"))
        )

    def lists_one(
        self,
        modules: tuple[str, ...] | None,
        resource_type: str,
        name: str,
        *path: str,
    ) -> bool:
        """Whether each list at an argument that refers to something has that
        reference as its only entry, with nothing around it.

        path is the argument, below the block that holds it if there is one.
        False where the files do not show it: a list that a function or a
        variable gives, a dynamic block, a resource that is not found.
        """
        *blocks, argument = path
        holders = self.bodies(modules, resource_type, name)
        for block in blocks:
            if self.generates(modules, resource_type, name, block) is not False:
                return False
            holders = [
                entry for holder in holders for entry in _listed(holder.get(block))
            ]
        values = [
            holder[argument] if isinstance(holder, dict) else ""
            for holder in holders
            if not isinstance(holder, dict) or argument in holder
        ]
        if not all(isinstance(value, list) for value in values):
            return False
        open_lists = [
            value
            for value in values
            if not all(isinstance(entry, str) and "${" not in entry for entry in value)
        ]
        return bool(open_lists) and all(
            len(value) == 1 and isinstance(value[0], str) and PLAIN.fullmatch(value[0])
            for value in open_lists
        )

    def refers_plainly(
        self, modules: tuple[str, ...] | None, kind: str, *path: str
    ) -> bool:
        """Whether an argument is written as one reference, or as a list of
        references and literals, wherever the files write it.

        kind and path lead to it: resource, type, name and argument, and
        output or module with a name and an argument. A resource has the block
        that holds the argument before it, if there is one. False where no
        file writes it, because then nothing shows what is around it.
        """
        *labels, argument = path
        holders: list[Any] = list(self.blocks(modules, kind))
        for label in labels:
            holders = [
                entry
                for holder in holders
                if isinstance(holder, dict)
                for entry in _listed(holder.get(label))
            ]
        written = [
            value
            for holder in holders
            if isinstance(holder, dict) and argument in holder
            for value in _listed(holder[argument])
        ]
        return bool(written) and all(
            isinstance(value, str) and ("${" not in value or PLAIN.fullmatch(value))
            for value in written
        )

    def blocks(self, modules: tuple[str, ...] | None, kind: str) -> list[dict]:
        """Every top-level block of a kind in the files of a module, or none
        if the module is not found."""
        module = self._module(modules) if modules is not None else None
        return [
            block
            for content in (module[1] if module else [])
            for block in _listed(content.get(kind))
            if isinstance(block, dict)
        ]

    def bodies(
        self, modules: tuple[str, ...] | None, resource_type: str, name: str
    ) -> list[dict]:
        """Every block that declares a resource, or none if it is not found."""
        return [
            declared[resource_type][name]
            for declared in self.blocks(modules, "resource")
            if name in declared.get(resource_type, {})
        ]

    def _read(self, directory: Path) -> tuple[Path, list[dict]] | None:
        """The files of one directory, or None if it holds no configuration."""
        contents = []
        for path in sorted(directory.iterdir()):
            if not path.name.endswith(SOURCE_ENDINGS) or path.name in SOURCE_ENDINGS:
                continue
            try:
                contents.append(
                    read_configuration(path.name, read_regular(path, path.name))
                )
            except NotConfiguration as exc:
                raise ValueError(f"{path.name}: {exc}") from exc
        return (directory, contents) if contents else None

    def _module(self, modules: tuple[str, ...]) -> tuple[Path, list[dict]] | None:
        if modules not in self._modules:
            directory = self._directory(modules)
            self._modules[modules] = self._read(directory) if directory else None
        return self._modules[modules]

    def _directory(self, modules: tuple[str, ...]) -> Path | None:
        """The directory of a child module, from the call in its parent."""
        parent = self._module(modules[:-1])
        if parent is None:
            return None
        directory, contents = parent
        # An override file can change the source and need not repeat it.
        sources = {
            body.get("source")
            for content in contents
            for called in _listed(content.get("module"))
            for name, body in called.items()
            if name == modules[-1] and isinstance(body.get("source"), str)
        }
        if len(sources) != 1:
            return None
        (source,) = sources
        if source.startswith(LOCAL_SOURCES):
            return _plain_directory(directory / source)
        return self._installed_modules().get(".".join(modules))

    def _installed_modules(self) -> dict[str, Path]:
        """The modules that terraform init copied below the root module."""
        if self._installed is not None:
            return self._installed
        self._installed = {}
        path = self.root / MANIFEST
        if not path.is_file():
            return self._installed
        try:
            document = json.loads(read_regular(path, MANIFEST))
        except (RecursionError, json.JSONDecodeError) as exc:
            raise ValueError(f"{MANIFEST}: cannot parse JSON") from exc
        records: Any = document.get("Modules") if isinstance(document, dict) else None
        if not isinstance(records, list) or not all(
            isinstance(record, dict) for record in records
        ):
            raise ValueError(f"{MANIFEST}: is not a record of installed modules")
        for record in records:
            key, place = record.get("Key"), record.get("Dir")
            if not isinstance(key, str) or not isinstance(place, str):
                continue
            directory = _plain_directory(self.root / place)
            # terraform init installs below the root module and nowhere else.
            if directory is not None and self.root in directory.parents:
                self._installed[key] = directory
        return self._installed
