"""Contract: silent exception swallows are ratcheted to zero.

``except ...: pass`` (handler body reduces to pass / a docstring only)
swallows a failure and reports nothing to anyone: not the operator, not the
debug log, not the scan result. The fleet has 49 of them as of this
baseline; each one is either a deliberate best-effort probe (discovery's
per-protocol timeouts) or a hidden bug. This test never lets the count grow
and makes every removal explicit.

The drift contract matches test_credential_log_leak.py: new sites fail the
test until fixed or baselined-with-justification; entries whose code is
fixed must be deleted from the baseline (stale lines also fail, so the
baseline cannot rot).

Allowed shapes that are NOT findings (a handler that does anything - even a
bare logger.debug - is already not silent, and handlers with a non-pass body
are never scanned): this scan is deliberately narrow.
"""

from __future__ import annotations

import ast
import pathlib
import unittest

from tests._ast_safe import safe_parse

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src" / "oida"
BASELINE = pathlib.Path(__file__).resolve().parent / "silent_except_baseline.txt"


def _collect_silent_handlers() -> set[tuple[str, int]]:
    """(relpath, lineno) of every except-handler whose body is only pass."""
    found: set[tuple[str, int]] = set()
    for py in sorted(SRC_ROOT.rglob("*.py")):
        if "__pycache__" in py.parts:
            continue
        try:
            tree = safe_parse(py.read_text(encoding="utf-8"))
        except SyntaxError:
            continue
        rel = py.relative_to(SRC_ROOT).as_posix()
        for node in ast.walk(tree):
            if not isinstance(node, ast.ExceptHandler):
                continue
            # A docstring (constant expression) is the only statement that
            # may accompany pass without making the handler non-silent.
            body = [
                s
                for s in node.body
                if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))
            ]
            if len(body) == 1 and isinstance(body[0], ast.Pass):
                found.add((rel, node.lineno))
    return found


def _load_baseline() -> set[tuple[str, int]]:
    snap: set[tuple[str, int]] = set()
    for line in BASELINE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        rel, _, lineno = line.rpartition(":")
        snap.add((rel, int(lineno)))
    return snap


class TestSilentExceptRatchet(unittest.TestCase):
    def test_silent_except_baseline_drift(self):
        """Snapshot lock - additions fail; fixed sites must leave the baseline."""
        current = _collect_silent_handlers()
        baseline = _load_baseline()

        added = current - baseline
        removed = baseline - current

        msg: list[str] = []
        if added:
            msg.append(
                "NEW silent `except: pass` sites - either handle the error, log "
                "it at debug, or narrow it; if it is a deliberate best-effort "
                "probe, add it to silent_except_baseline.txt with a comment "
                "explaining why:"
            )
            msg.extend(f"  + {rel}:{ln}" for rel, ln in sorted(added))
        if removed:
            msg.append(
                "\nBaseline entries no longer silent (fixed) - REMOVE them from "
                "silent_except_baseline.txt so the baseline only ever shrinks:"
            )
            msg.extend(f"  - {rel}:{ln}" for rel, ln in sorted(removed))
        if msg:
            self.fail("\n".join(msg))


if __name__ == "__main__":
    unittest.main()
