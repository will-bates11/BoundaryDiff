"""The manifest files of a directory, in YAML and in JSON.

``kubectl apply -f`` takes a ``.json`` file as well, and most JSON files of a
repository are no manifests. One that holds no resource is passed over, so
that it neither ends a scan nor leaves a gap. One that names the two fields of
a resource and cannot be read may be a manifest, and is reported.
"""

import json
import os
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any, BinaryIO

import yaml

from boundarydiff.parsers.manifest_yaml import ManifestLoader, read_plain
from boundarydiff.parsers.source import (
    MAX_SOURCE_BYTES,
    PathExclusions,
    read_regular,
    scan_paths,
)

MANIFEST_SUFFIXES = (".yaml", ".yml")
JSON_SUFFIX = ".json"
# Terraform reads these.
TERRAFORM_ENDINGS = (".tf.json", ".tofu.json", ".tfvars.json")
FIELDS = (b"apiVersion", b"kind")
CHUNK = 1024 * 1024


def _names_fields(file: BinaryIO, start: bytes) -> bool:
    """Whether a file too large to read holds the names of both fields."""
    missing = set(FIELDS)
    longest = max(map(len, FIELDS))
    held = start
    while True:
        missing = {field for field in missing if field not in held}
        if not missing:
            return True
        chunk = file.read(CHUNK)
        if not chunk:
            return False
        # A name can stand across two parts.
        held = held[-longest:] + chunk


def _candidate(path: Path) -> tuple[bool, str | None]:
    """Whether a JSON file may hold a manifest, and its text if it can be
    read."""
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            return True, None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        flags |= getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as file:
            if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
                return True, None
            data = file.read(MAX_SOURCE_BYTES + 1)
            if len(data) > MAX_SOURCE_BYTES:
                return _names_fields(file, data), None
    except OSError:
        return True, None
    named = all(field in data for field in FIELDS)
    try:
        # A name can be written with escapes.
        return named or b"\\u" in data, data.decode("utf-8")
    except UnicodeDecodeError:
        return named, None


def manifest_files(
    root: str, exclusions: PathExclusions
) -> Iterator[tuple[str, str | None]]:
    """The relative path and the text of each file that may hold manifests.
    None in place of the text of a JSON file that cannot be read."""
    for path, relative in scan_paths(root, exclusions):
        if path.suffix in MANIFEST_SUFFIXES:
            yield relative, read_regular(path, relative)
        elif path.suffix == JSON_SUFFIX and not path.name.endswith(TERRAFORM_ENDINGS):
            candidate, text = _candidate(path)
            if candidate:
                yield relative, text


def _number(text: str) -> Any:
    """A number as the same text is read in YAML."""
    return read_plain(text)[1]


def _refuse(text: str) -> Any:
    raise ValueError(f"{text} is no JSON")


DECODER = json.JSONDecoder(
    parse_float=_number, parse_int=_number, parse_constant=_refuse
)


def _documents(text: str) -> list:
    text = text.removeprefix("\ufeff").strip()
    # As kubectl decides which of the two a file holds.
    if not text.startswith("{"):
        return list(yaml.load_all(text, Loader=ManifestLoader))
    documents = []
    position = 0
    while position < len(text):
        document, position = DECODER.raw_decode(text, position)
        documents.append(document)
        while position < len(text) and text[position].isspace():
            position += 1
    return documents


def json_resources(text: str) -> list[dict] | None:
    """The documents of a JSON file that are resources. None for a file that
    names the fields of one and cannot be read."""
    try:
        documents = _documents(text)
    except (RecursionError, ValueError, yaml.YAMLError):
        named = all(field.decode() in text for field in FIELDS)
        return None if named else []
    return [
        document
        for document in documents
        if isinstance(document, dict)
        and all(isinstance(document.get(field.decode()), str) for field in FIELDS)
    ]
