"""Contract: runner failure paths stamp ``results["success"] = False``.

``run()`` maps ``success=None -> True``, so a runner path that reports a
failure (``self.logger.fail(...)``) and then returns WITHOUT stamping
``results["success"] = False`` ships a false positive: the operator sees a
red line but the exit status and JSON say the scan succeeded.

Detector scope (deliberately narrow to stay low-false-positive):

* files: ``src/oida/protocols/*/cli_runner.py`` and ``*/mixins/*.py`` (the
  Layer-2 runner, where ``self.results`` is in scope);
* a finding is a statement-level ``logger.fail(...)`` / ``self.logger.fail``
  / ``self.log.fail`` that is followed, later in the SAME block, by a
  ``return`` (a failure that ends the path), even if other statements such
  as ``results["error"] = ...`` sit in between: setting only an error is
  the commonest partial fix and still reports success;
* it is NOT a finding when any statement in that block up to and including
  that ``return`` stamps failure: an assignment/update mentioning
  ``success`` and ``False``, or a call whose name contains ``stamp``,
  starts with ``_fail`` / ``record_``, contains ``refuse``, or is
  ``require_confirm`` (the central helpers: ``stamp_failure``,
  ``record_connect_failure``, ``_fail_action``, ...).

Fail-then-continue sites, helpers whose caller stamps, and informational
"not found" displays are not distinguishable by AST; any such site that
trips the detector is baselined, not "fixed" by a spurious stamp.

Baseline keys are ``<path-under-protocols>:<function>#<n>`` (n = 1-based
order of findings in that function), line-number free so unrelated edits do
not churn it. The drift contract matches test_silent_except_ratchet.py: new
sites fail the test; fixed sites must be deleted from
success_bookkeeping_baseline.txt (stale lines also fail). When you fix one,
remove its baseline line AND stamp ``results["success"] = False`` (use the
runner's central stamp helper) - do not just delete the line. Then check no
SUCCESS path now reports success=False.
"""

from __future__ import annotations

import ast
import pathlib

from tests._ast_safe import safe_parse

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PROTO_ROOT = REPO_ROOT / "src" / "oida" / "protocols"
BASELINE = pathlib.Path(__file__).resolve().parent / "success_bookkeeping_baseline.txt"


def _is_log_expr(expr: ast.expr) -> bool:
    """``logger`` / ``self.logger`` / ``log`` / ``self.log`` (the receiver of ``.fail``)."""
    name = expr.attr if isinstance(expr, ast.Attribute) else getattr(expr, "id", "")
    return name in {"logger", "log"}


def _is_logger_fail(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Call)
        and isinstance(stmt.value.func, ast.Attribute)
        and stmt.value.func.attr == "fail"
        and _is_log_expr(stmt.value.func.value)
    )


def _stamps_failure(stmt: ast.stmt) -> bool:
    text = ast.unparse(stmt)
    if "success" in text and "False" in text:
        return True
    for node in ast.walk(stmt):
        if isinstance(node, ast.Call):
            f = node.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
            if (
                "stamp" in name
                or name.startswith(("_fail", "record_"))
                or "refuse" in name
                or name == "require_confirm"
            ):
                return True
    return False


def find_unstamped_failures(source: str, rel: str) -> set[str]:
    """Baseline keys of ``logger.fail`` + ``return`` paths with no stamp."""
    tree = safe_parse(source)
    found: set[str] = set()
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        hits: list[int] = []
        for blk in ast.walk(fn):
            for fld in ("body", "orelse", "finalbody"):
                stmts = getattr(blk, fld, None)
                if not isinstance(stmts, list):
                    continue
                for i, st in enumerate(stmts):
                    if not _is_logger_fail(st):
                        continue
                    ret = next(
                        (j for j in range(i + 1, len(stmts)) if isinstance(stmts[j], ast.Return)),
                        None,
                    )
                    if ret is None:
                        continue
                    if any(_stamps_failure(x) for x in stmts[: ret + 1]):
                        continue
                    hits.append(st.lineno)
        for n, _ in enumerate(sorted(set(hits)), 1):
            found.add(f"{rel}:{fn.name}#{n}")
    return found


def _collect() -> set[str]:
    found: set[str] = set()
    for py in sorted(PROTO_ROOT.rglob("*.py")):
        if "__pycache__" in py.parts:
            continue
        if not (py.name == "cli_runner.py" or py.parent.name == "mixins"):
            continue
        try:
            src = py.read_text(encoding="utf-8")
            found |= find_unstamped_failures(src, py.relative_to(PROTO_ROOT).as_posix())
        except SyntaxError:
            continue
    return found


def _load_baseline() -> set[str]:
    return {
        line.strip()
        for line in BASELINE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }


def test_success_bookkeeping_baseline_drift():
    """Additions fail; fixed sites must leave the baseline."""
    current, baseline = _collect(), _load_baseline()
    added, removed = current - baseline, baseline - current
    msg: list[str] = []
    if added:
        msg.append(
            'NEW `logger.fail(...)` + `return` without `results["success"] = False` '
            "(run() maps success=None -> True, a false positive). Stamp failure "
            "with the runner's helper, or baseline with a justification:"
        )
        msg.extend(f"  + {k}" for k in sorted(added))
    if removed:
        msg.append(
            "\nBaseline entries now stamped/gone - REMOVE them from "
            "success_bookkeeping_baseline.txt so the baseline only shrinks:"
        )
        msg.extend(f"  - {k}" for k in sorted(removed))
    assert not msg, "\n".join(msg)


_BAD = (
    "class R:\n    def f(self):\n        if x:\n"
    "            self.logger.fail('boom')\n            return\n"
)


def test_detector_flags_unstamped_and_accepts_stamped():
    assert find_unstamped_failures(_BAD, "p/cli_runner.py") == {"p/cli_runner.py:f#1"}
    stamped = _BAD.replace(
        "            return", "            self.results['success'] = False\n            return"
    )
    assert not find_unstamped_failures(stamped, "p")
    helper = _BAD.replace(
        "            return", "            stamp_failure(self, 'b')\n            return"
    )
    assert not find_unstamped_failures(helper, "p")
    cont = _BAD.replace("            return", "            print(1)\n            return")
    assert find_unstamped_failures(cont, "p")  # fail, other code, return: still a gap
    err_only = _BAD.replace(
        "            return", "            self.results['error'] = 'b'\n            return"
    )
    assert find_unstamped_failures(err_only, "p")  # error without success=False
    log_alias = _BAD.replace("self.logger.fail", "self.log.fail")
    assert find_unstamped_failures(log_alias, "p")
    no_ret = _BAD.replace("            return\n", "            pass\n")
    assert not find_unstamped_failures(no_ret, "p")  # no return in the block
