"""Control characters: rejected in agent input, escaped on every terminal output.

An agent controls the text a human later reads in `smcp proposals ...` and `smcp audit tail`. Terminal escape
sequences (CSI `\\x1b[2K` erases the line, `\\x1b[8m` hides text, OSC 52 writes the clipboard), carriage returns
and Unicode bidi overrides can make the reviewer see something other than what will be applied.
"""

from __future__ import annotations

import re

# C0 except \t and \n, DEL, C1, and bidi embedding/override/isolate controls and marks.
FORBIDDEN_RX = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\x80-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def forbidden_chars(text: str) -> list[str]:
    return sorted({f"U+{ord(c):04X}" for c in FORBIDDEN_RX.findall(text)})


def check_safe_text(text: str) -> str:
    """pydantic AfterValidator for agent-supplied strings."""
    bad = forbidden_chars(text)
    if bad:
        raise ValueError(f"control or bidi characters are not allowed: {', '.join(bad[:5])}")
    return text


def has_hidden_chars(text: str) -> bool:
    """True for any non-printable character other than newline and tab (incl. zero-width and bidi)."""
    return any(not c.isprintable() and c not in "\n\t" for c in text)


def term_escape(value: object) -> str:
    """Render any value as a single printable line: every non-printable character becomes a visible escape."""
    out = []
    for c in str(value):
        if c.isprintable():
            out.append(c)
        elif c == "\n":
            out.append("\\n")
        elif c == "\t":
            out.append("\\t")
        elif c == "\r":
            out.append("\\r")
        elif ord(c) < 0x100:
            out.append(f"\\x{ord(c):02x}")
        elif ord(c) < 0x10000:
            out.append(f"\\u{ord(c):04x}")
        else:
            out.append(f"\\U{ord(c):08x}")
    return "".join(out)
