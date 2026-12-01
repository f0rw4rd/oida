# -*- coding: utf-8 -*-
"""
Login scanner utility for ICS protocol modules.

Wordlist helpers shared by the protocol brute-force code: literal file
loading, the password source parser and the wordlist source label.
"""

from typing import List, Optional

from oida.utils.ics_logger import log, get_module_logger

_logger = get_module_logger(__name__)


def format_wordlist_source(path: Optional[str], default_label: str = "built-in defaults") -> str:
    """Return a safe, log-friendly label for a wordlist source.

    Strips the directory component because full paths can leak engagement
    context to screen output and JSON logs (e.g.
    ``/home/pentester/clients/acmecorp/internal-creds.txt`` discloses both
    the operator's filesystem layout and the client name). The basename is
    still useful for the operator (they recognise the file) but doesn't
    travel beyond their shell.

    Use this helper for every user-facing message that mentions where a
    password / wordlist came from. Pass-through for in-process operations
    (file opens, scanner internals) still uses the full path - only the
    display label changes.

    Args:
        path: Full path to a wordlist file, or ``None`` when defaults are used.
        default_label: Returned when ``path`` is falsy.

    Returns:
        ``"<basename>"`` when ``path`` is a non-empty string, otherwise
        ``default_label``.
    """
    if not path:
        return default_label
    import os

    return os.path.basename(path)


def _load_file_lines(filepath: str, *, comments: bool = False) -> List[str]:
    """Load the non-empty lines of a wordlist file, taken literally.

    Only the line terminator is removed (no strip, no comment syntax) unless
    ``comments=True``, which bundled data files use. Decoding is per line so a
    non-UTF-8 byte cannot truncate the list; see ``oida.utils.wordlist`` for
    what the latin-1 fallback does and does not preserve.
    """
    from oida.utils.wordlist import read_wordlist_lines

    try:
        return read_wordlist_lines(filepath, comments=comments)
    except Exception as e:
        log(f"Failed to read file {filepath}: {e}", level="error")
        return []


def load_passwords(source: Optional[str], protocol: str = "generic") -> List[str]:
    """Load passwords from source or fall back to protocol defaults.

    Args:
        source: File path (file:path), comma-separated list, or None for defaults.
            A file is read literally (no strip, no comment syntax). An inline
            list splits on ',' and strips each item, so a password containing
            ',' or padding spaces must come from a file.
        protocol: Protocol name for default credentials lookup

    Returns:
        List of passwords to test
    """
    from oida.utils.default_credentials import get_protocol_defaults

    if source is None:
        # Fall back to protocol defaults
        defaults = get_protocol_defaults(protocol)
        if defaults:
            log(f"Using {len(defaults)} built-in default passwords for {protocol}")
            return defaults
        return []

    if source.startswith("file:"):
        return _load_file_lines(source[5:])

    return [p.strip() for p in source.split(",") if p.strip()]
