"""Text from scanned input, as one line that is safe to print."""

import re
import unicodedata

# A CI runner takes a line that starts with "::" for a command, and these two
# wherever they stand in a line.
RUNNER_COMMAND = re.compile(r"#(?=#(?:\[|vso\[))")
LINE_BREAKS = re.compile(r"\s*[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]\s*")


def _shown(character: str) -> str:
    # Control and format characters, among them the terminal escape and the
    # marks that reverse the direction of text, and halves of a surrogate pair.
    if unicodedata.category(character) not in ("Cc", "Cf", "Cs"):
        return character
    code = ord(character)
    if code < 0x100:
        return f"\\x{code:02x}"
    return f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}"


def terminal_text(value: object) -> str:
    """One line for a terminal or a CI log.

    A name comes from the change under review. Printed as it is, a line break
    in it starts a line of its own, which a runner can read as a command and a
    reader as a decision.
    """
    line = LINE_BREAKS.sub(" ", str(value)).replace("\t", " ").strip()
    line = RUNNER_COMMAND.sub(r"\\x23", line)
    return "".join(map(_shown, line)) if not line.isprintable() else line
