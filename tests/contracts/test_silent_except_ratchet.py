"""Contract: silent exception swallows are ratcheted to zero.

``except ...: pass`` (handler body reduces to pass, ``...`` or a docstring)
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
            if _is_silent_body(node.body):
                found.add((rel, node.lineno))
    return found


def _is_silent_body(stmts: list[ast.stmt]) -> bool:
    """True when a handler body does nothing: pass or ``...``, plus docstrings.

    Only string constants are dropped as docstrings. ``...`` is an
    Ellipsis constant too, and dropping every constant made
    ``except Exception: ...`` reduce to an empty body that never matched.
    """
    body = [
        s
        for s in stmts
        if not (
            isinstance(s, ast.Expr)
            and isinstance(s.value, ast.Constant)
            and isinstance(s.value.value, str)
        )
    ]
    if not body:  # docstring-only handler
        return True
    return len(body) == 1 and (
        isinstance(body[0], ast.Pass)
        or (
            isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and body[0].value.value is Ellipsis
        )
    )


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


class TestSilentBodyDetector(unittest.TestCase):
    """The detector itself: which handler bodies count as silent."""

    @staticmethod
    def _handler_body(src: str) -> list[ast.stmt]:
        tree = ast.parse(src)
        handler = next(n for n in ast.walk(tree) if isinstance(n, ast.ExceptHandler))
        return handler.body

    def test_ellipsis_body_is_silent(self):
        body = self._handler_body("try:\n    f()\nexcept Exception:\n    ...\n")
        self.assertTrue(_is_silent_body(body))

    def test_pass_body_is_silent(self):
        body = self._handler_body("try:\n    f()\nexcept Exception:\n    pass\n")
        self.assertTrue(_is_silent_body(body))

    def test_docstring_plus_ellipsis_is_silent(self):
        body = self._handler_body('try:\n    f()\nexcept Exception:\n    "why"\n    ...\n')
        self.assertTrue(_is_silent_body(body))

    def test_docstring_only_is_silent(self):
        body = self._handler_body('try:\n    f()\nexcept Exception:\n    "why"\n')
        self.assertTrue(_is_silent_body(body))

    def test_other_constant_is_not_silent_shape(self):
        # A bare non-string constant is odd but not the pass/... idiom.
        body = self._handler_body("try:\n    f()\nexcept Exception:\n    0\n")
        self.assertFalse(_is_silent_body(body))

    def test_logging_body_is_not_silent(self):
        body = self._handler_body("try:\n    f()\nexcept Exception as e:\n    log.debug(e)\n")
        self.assertFalse(_is_silent_body(body))


if __name__ == "__main__":
    unittest.main()
