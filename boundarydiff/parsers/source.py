import os
import re
import stat
from collections.abc import Callable
from functools import partial
from pathlib import Path, PureWindowsPath
from typing import Iterable, Iterator, Tuple

MAX_SOURCE_BYTES = 8 * 1024 * 1024
# Directories of tools, which a scan passes over wherever they are.
SKIPPED_DIRECTORIES = frozenset({".git", ".terraform"})


def _segment(text: str) -> str:
    """One path segment of a pattern as a regular expression. * and ? do not
    reach past the segment, and every other character stands for itself."""
    return "".join(
        "[^/]*" if char == "*" else "[^/]" if char == "?" else re.escape(char)
        for char in text
    )


def _compile(pattern: str) -> re.Pattern[str]:
    segments = pattern.removesuffix("/").split("/")
    if "\\" in pattern or any(part in ("", ".", "..") for part in segments):
        # A pattern is read from the scan root down and never leaves it.
        raise ValueError(
            f"--exclude {pattern!r}: expected a path or glob below the scan "
            "root, with / between its parts"
        )
    last = len(segments) - 1
    expression = ""
    for index, part in enumerate(segments):
        if part == "**":
            # Any number of whole segments, and at the end at least one.
            expression += "[^/]+(?:/[^/]+)*" if index == last else "(?:[^/]+/)*"
        else:
            expression += _segment(part) + ("" if index == last else "/")
    return re.compile(expression)


class PathExclusions:
    """Paths that a scan is told not to read.

    A pattern names a path below the scan root. * and ? match within one
    segment, ** matches any number of segments, and a pattern that names a
    directory covers everything in it. What is excluded is not analyzed, so
    the caller records it in the coverage of the scan.
    """

    def __init__(self, patterns: Iterable[str]) -> None:
        self._patterns = tuple(_compile(pattern) for pattern in patterns)

    def __bool__(self) -> bool:
        return bool(self._patterns)

    def covering(self, relative: str) -> str | None:
        """The excluded path that covers this one: the topmost directory a
        pattern names, with a trailing slash, or the path itself. None for a
        path that is not excluded."""
        parts = relative.split("/")
        for count in range(1, len(parts) + 1):
            prefix = "/".join(parts[:count])
            if any(pattern.fullmatch(prefix) for pattern in self._patterns):
                return prefix if count == len(parts) else prefix + "/"
        return None


NO_EXCLUSIONS = PathExclusions(())


def _raise_walk_error(error: OSError) -> None:
    raise ValueError("Cannot enumerate the scan directory") from error


def scan_paths(
    root: str,
    exclusions: PathExclusions = NO_EXCLUSIONS,
    excluded: list[Tuple[str, bool]] | None = None,
) -> Iterator[Tuple[Path, str]]:
    """The files below root that are not excluded. Each excluded entry is
    added to excluded with whether it is a link: a directory with a trailing
    slash, and a file or a link by its name."""
    if not Path(root).is_dir():
        raise ValueError("Scan input must be a directory")

    skipped = excluded if excluded is not None else []
    root_path = Path(root).resolve()
    for current, directories, files in os.walk(root_path, onerror=_raise_walk_error):
        directory = Path(current)
        kept = []
        for name in sorted(directories):
            if name in SKIPPED_DIRECTORIES:
                continue
            path = directory / name
            relative = path.relative_to(root_path).as_posix()
            # An excluded directory is not entered, whatever it is. Its
            # parents are not excluded, or the walk would not be here.
            if exclusions.covering(relative) is not None:
                # A link is one entry, as it is in a commit, and no directory.
                link = path.is_symlink()
                skipped.append((relative if link else relative + "/", link))
                continue
            if path.is_symlink():
                raise ValueError(f"{relative}: symlink directory in scan input")
            kept.append(name)
        directories[:] = kept
        for name in sorted(files):
            path = directory / name
            relative = path.relative_to(root_path).as_posix()
            if exclusions.covering(relative) is not None:
                skipped.append((relative, path.is_symlink()))
                continue
            yield path, relative


def source_files(
    root: str, suffixes: Tuple[str, ...], exclusions: PathExclusions = NO_EXCLUSIONS
) -> Iterator[Tuple[str, str]]:
    """Read bounded, regular manifest files and retain relative evidence paths."""
    for path, relative in scan_paths(root, exclusions):
        if path.suffix in suffixes:
            yield relative, read_regular(path, relative)


def source_readers(
    root: str, endings: Tuple[str, ...], exclusions: PathExclusions = NO_EXCLUSIONS
) -> Iterator[Tuple[str, Callable[[], str]]]:
    """Relative paths of files whose names end as given, each with a function
    that reads it as source_files would. Nothing is opened until then, so the
    caller can leave a file unread. A name that is only an ending is not such
    a file."""
    for path, relative in scan_paths(root, exclusions):
        if path.name.endswith(endings) and path.name not in endings:
            yield relative, partial(read_regular, path, relative)


def excluded_paths(
    root: str, exclusions: PathExclusions, endings: Tuple[str, ...]
) -> list[str]:
    """What the exclusions take out of a scan of root: every excluded
    directory, every excluded link, and every excluded file that the scan
    would otherwise have read, which is one whose name ends as given. Any
    other excluded file is one that the scan passes over in any case."""
    found: list[Tuple[str, bool]] = []
    for _ in scan_paths(root, exclusions, found):
        pass
    return sorted(
        path
        for path, link in found
        if link or path.endswith("/") or path.endswith(endings)
    )


def scanned_name(relative: str, endings: Tuple[str, ...]) -> bool:
    """Whether a scan would read the file at this path, going by the path
    alone: its name ends as given and is more than an ending, and it is in no
    directory that a scan passes over."""
    *directories, name = relative.split("/")
    return (
        name.endswith(endings)
        and name not in endings
        and SKIPPED_DIRECTORIES.isdisjoint(directories)
    )


def excluded_inputs(
    root: str, exclusions: PathExclusions, endings: Tuple[str, ...]
) -> list[str]:
    """The files under the excluded paths of root that a scan would
    otherwise have read.

    They are found by name. An excluded directory is listed and nothing in it
    is opened or followed, and a link is an entry by its name, as it is in a
    commit. A directory that cannot be listed ends the scan, since its files
    could not be compared with those of another scan.
    """
    found: list[Tuple[str, bool]] = []
    for _ in scan_paths(root, exclusions, found):
        pass
    root_path = Path(root).resolve()
    names = []
    for path, _ in found:
        # Only a directory that is no link has the slash, and is listed.
        if not path.endswith("/"):
            names.append(path)
            continue
        for current, directories, files in os.walk(
            root_path / path, onerror=_raise_walk_error
        ):
            directory = Path(current)
            entries = list(files)
            kept = []
            for name in directories:
                if (directory / name).is_symlink():
                    entries.append(name)
                elif name not in SKIPPED_DIRECTORIES:
                    kept.append(name)
            directories[:] = kept
            names.extend(
                (directory / name).relative_to(root_path).as_posix() for name in entries
            )
    return sorted(name for name in names if scanned_name(name, endings))


def source_file(path: Path, suffixes: Tuple[str, ...]) -> Tuple[str, str]:
    """Read one explicitly selected manifest."""
    if path.suffix not in suffixes:
        raise ValueError(f"{path.name}: expected a YAML manifest")
    resolved = path.parent.resolve() / path.name
    return path.name, read_regular(resolved, path.name)


def read_beside(root: str, exclusions: PathExclusions, relative: str) -> str | None:
    """The text of a file that an input names, by its path from the root of
    the scan. None for one that is outside the root, excluded, no regular file
    of the scan, or not text. Only a digest of it is kept, or the
    statements of a policy."""
    parts = relative.split("/")
    # Refused before the file system sees it. This reads an absolute path of
    # either kind of system, whichever the scan runs on.
    if (
        ".." in parts
        or PureWindowsPath(relative).anchor
        or not SKIPPED_DIRECTORIES.isdisjoint(parts)
        or exclusions.covering(relative) is not None
    ):
        return None
    try:
        return read_regular(Path(root).resolve().joinpath(*parts), relative)
    except ValueError:
        return None


def read_regular(path: Path, relative: str) -> str:
    try:
        if path.resolve(strict=True) != path or not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError("expected a regular file")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        flags |= getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as file:
            if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
                raise ValueError("expected a regular file")
            data = file.read(MAX_SOURCE_BYTES + 1)
        if len(data) > MAX_SOURCE_BYTES:
            raise ValueError("manifest exceeds the 8 MiB scan limit")
        return data.decode("utf-8")
    except (OSError, UnicodeError) as exc:
        raise ValueError(f"{relative}: cannot read a UTF-8 manifest") from exc
    except ValueError as exc:
        raise ValueError(f"{relative}: {exc}") from exc
