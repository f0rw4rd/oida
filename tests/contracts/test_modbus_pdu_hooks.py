"""Contract: every custom pymodbus PDU implements the x_encode/x_decode hooks.

pymodbus 3.16 frames a request through ``pdu.x_encode()`` and decodes a
response through ``x_decode()``; earlier releases called ``encode()`` /
``decode()``. A subclass that only overrides the old names inherits the
base hook, frames ``None``, and every probe dies with a TypeError that the
callers swallow (FC enumeration, discovery and the fuzzer silently found
nothing after the 3.15 -> 3.16 bump).

Rule enforced by AST over ``src/oida/``: every class whose bases name
``ModbusPDU`` defines both ``x_encode`` and ``x_decode``, as methods or as
class-level aliases. No baseline: the tree is clean.
"""

from __future__ import annotations

import ast
import pathlib

from tests._ast_safe import safe_parse

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src" / "oida"
REQUIRED = {"x_encode", "x_decode"}


def _defined_names(cls: ast.ClassDef) -> set[str]:
    names = set()
    for node in cls.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
    return names


def _pdu_classes():
    for path in sorted(SRC_ROOT.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        if "ModbusPDU" not in source:
            continue
        for node in ast.walk(safe_parse(source)):
            if isinstance(node, ast.ClassDef) and any(
                ast.unparse(b).split(".")[-1] == "ModbusPDU" for b in node.bases
            ):
                yield path.relative_to(REPO_ROOT), node


def test_custom_pdus_implement_x_hooks():
    missing = [
        f"{path}:{cls.lineno} {cls.name} lacks {sorted(REQUIRED - _defined_names(cls))}"
        for path, cls in _pdu_classes()
        if not REQUIRED <= _defined_names(cls)
    ]
    assert not missing, "\n".join(missing)


def test_scan_finds_the_known_pdus():
    """Guard against the contract passing because the scan found nothing."""
    names = {cls.name for _, cls in _pdu_classes()}
    assert {"GenericPDU", "CustomFCRequest", "CustomFCResponse"} <= names, names
