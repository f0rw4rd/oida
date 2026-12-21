"""Contract: tests never clear a real class's ``__abstractmethods__``.

``BaseFuzzer.__abstractmethods__ = frozenset()`` lets a test build a bare
instance, but it is a process-wide change that nothing undoes. Every later
test on the same xdist worker then sees an abstract class that no longer
checks its abstract methods, and a test that forgets the assignment passes
or fails depending on which tests ran before it on that worker
(test_calibration_runs_once_per_fuzzer failed the v1.1.0 release dry run
that way).

Clear it on a throwaway subclass instead (``cls = type("_Bare", (Base,),
{})``; ``cls.__abstractmethods__ = frozenset()``). This scan flags an
assignment whose target is ``<Name>.__abstractmethods__`` where ``Name``
starts with an uppercase letter, i.e. a class referenced by name; a local
variable such as ``cls`` is fine.
"""

from __future__ import annotations

import ast
import pathlib

from tests._ast_safe import safe_parse

TESTS_ROOT = pathlib.Path(__file__).resolve().parents[1]


def _offenders() -> list[str]:
    found = []
    for path in sorted(TESTS_ROOT.rglob("*.py")):
        tree = safe_parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            for target in node.targets:
                if (
                    isinstance(target, ast.Attribute)
                    and target.attr == "__abstractmethods__"
                    and isinstance(target.value, ast.Name)
                    and target.value.id[:1].isupper()
                ):
                    rel = path.relative_to(TESTS_ROOT.parent)
                    found.append(f"{rel}:{node.lineno} {target.value.id}")
    return found


def test_no_test_clears_a_real_class_abstractmethods():
    offenders = _offenders()
    assert not offenders, (
        "These tests clear a real class's __abstractmethods__, which leaks to "
        "every later test on the worker. Clear it on a throwaway subclass:\n  "
        + "\n  ".join(offenders)
    )
