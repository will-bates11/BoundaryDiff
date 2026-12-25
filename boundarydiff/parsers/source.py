import os
import stat
from pathlib import Path
from typing import Iterator, Tuple

MAX_SOURCE_BYTES = 8 * 1024 * 1024


def _raise_walk_error(error: OSError) -> None:
    raise ValueError("Cannot enumerate the scan directory") from error


def _scan_paths(root: str) -> Iterator[Tuple[Path, str]]:
    if not Path(root).is_dir():
        raise ValueError("Scan input must be a directory")

    root_path = Path(root).resolve()
    for current, directories, files in os.walk(root_path, onerror=_raise_walk_error):
        directory = Path(current)
        directories[:] = sorted(
            name for name in directories if name not in {".git", ".terraform"}
        )
        for name in directories:
            path = directory / name
            if path.is_symlink():
                relative = path.relative_to(root_path).as_posix()
                raise ValueError(f"{relative}: symlink directory in scan input")
        for name in sorted(files):
            path = directory / name
            yield path, path.relative_to(root_path).as_posix()


def source_files(root: str, suffixes: Tuple[str, ...]) -> Iterator[Tuple[str, str]]:
    """Read bounded, regular manifest files and retain relative evidence paths."""
    for path, relative in _scan_paths(root):
        if path.suffix in suffixes:
            yield relative, _read_regular(path, relative)


def source_names(root: str, endings: Tuple[str, ...]) -> Iterator[str]:
    """Relative paths of files whose names end as given, without reading them."""
    for path, relative in _scan_paths(root):
        if path.name.endswith(endings):
            yield relative


def source_file(path: Path, suffixes: Tuple[str, ...]) -> Tuple[str, str]:
    """Read one explicitly selected manifest."""
    if path.suffix not in suffixes:
        raise ValueError(f"{path.name}: expected a YAML manifest")
    resolved = path.parent.resolve() / path.name
    return path.name, _read_regular(resolved, path.name)


def _read_regular(path: Path, relative: str) -> str:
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
