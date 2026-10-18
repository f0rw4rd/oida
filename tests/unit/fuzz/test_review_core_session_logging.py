"""Importing the fuzz session package must not pin 'oida.fuzz' logging."""

import subprocess
import sys
import textwrap

_SCRIPT = textwrap.dedent(
    """
    import logging, sys
    from oida.fuzz_cli import setup_fuzz_logging
    import oida.fuzz.core.session  # noqa: F401
    setup_fuzz_logging(sys.argv[1] == "1")
    l = logging.getLogger("oida.fuzz.x")
    l.debug("DBG")
    l.info("INF")
    """
)


def _run(verbose: str):
    p = subprocess.run(
        [sys.executable, "-c", _SCRIPT, verbose], capture_output=True, text=True, timeout=60
    )
    assert p.returncode == 0, p.stderr
    return p.stdout + p.stderr


def test_verbose_shows_debug_records():
    assert "DBG" in _run("1")


def test_quiet_suppresses_info_records():
    out = _run("0")
    assert "INF" not in out
    assert "DBG" not in out
