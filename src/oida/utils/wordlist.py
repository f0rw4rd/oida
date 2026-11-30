"""Literal wordlist reading shared by every protocol that takes an operator wordlist.

Operator wordlists (``file:`` sources, ``-p FILE`` style inputs) are taken
literally: only the line terminator (``\\n`` or ``\\r\\n``) is removed and empty
lines are skipped. Nothing else is touched, because a password may legally
start or end with spaces (space-padded ICS codes) or start with ``#`` (real
cracking wordlists such as rockyou contain such lines).

Bundled OIDA data files that carry ``#`` comments opt in with
``comments=True``.

Bytes that are not valid UTF-8 are decoded per line with a latin-1 fallback so
one bad line cannot truncate the list. That keeps every line, but it is only a
faithful round trip for senders that re-encode the string as latin-1 (pysnmp
OctetString does). A sender that encodes UTF-8 (paho MQTT) transmits the
latin-1-decoded byte 0xe9 as c3 a9, not e9: raw-byte wordlists need a
bytes-aware path in that protocol.
"""

from typing import List


def decode_wordlist_line(raw: bytes) -> str:
    """Decode one wordlist line: UTF-8 first, latin-1 when that fails."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def strip_line_terminator(line: str) -> str:
    """Remove one trailing ``\\n``, ``\\r\\n`` or bare ``\\r``; nothing else."""
    if line.endswith("\r\n"):
        return line[:-2]
    if line.endswith("\n") or line.endswith("\r"):
        return line[:-1]
    return line


def read_wordlist_lines(filepath: str, *, comments: bool = False) -> List[str]:
    """Return the entries of a wordlist file, one per non-empty line.

    Args:
        filepath: file to read (raises OSError when it cannot be opened).
        comments: when True, lines starting with ``#`` are dropped. Only for
            bundled data files; operator wordlists are never comment-parsed.
    """
    lines: List[str] = []
    with open(filepath, "rb") as f:
        for raw in f:
            line = strip_line_terminator(decode_wordlist_line(raw))
            if not line:
                continue
            if comments and line.startswith("#"):
                continue
            lines.append(line)
    return lines
