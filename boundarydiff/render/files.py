"""Output files that appear under their name only once they are complete."""

import os
import secrets
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Iterator, TextIO


@contextmanager
def output_file(path: Path | str) -> Iterator[TextIO]:
    """Open ``path`` for writing text, and put it in place when the block ends.

    The text goes to a temporary file beside ``path``, which then replaces it.
    A writer that fails part way through leaves ``path`` as it was, absent or
    holding an earlier complete file, so a later command never reads half an
    artifact. Replacing also means that a link at ``path`` is not written
    through.
    """
    path = Path(path)
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    # O_EXCL refuses a name that already exists, link or file. The mode is the
    # one an ordinary new file gets, so the umask decides who can read it.
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
        0o666,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            yield file
        os.replace(temporary, path)
    except BaseException:
        with suppress(OSError):
            os.unlink(temporary)
        raise
