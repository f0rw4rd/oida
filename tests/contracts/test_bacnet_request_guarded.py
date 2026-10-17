"""Contract: every BACnet ``<app>.request(...)`` is guarded against nacks.

bacpypes3 raises ``ErrorRejectAbortNack`` (a ``BaseException``, not an
``Exception``) out of ``app.request()`` on a device error/reject/abort reply.
``except Exception`` does not catch it, so one bare request crashed the whole
scan (shipped HIGH bug). The fix routes requests through
``constants.guarded_request`` (converts the nack to ``BACnetDeviceError``).

Rule enforced by AST over ``src/oida/protocols/bacnet/``: every ``X.request(``
call must be inside a ``try`` body, in the same function, whose handlers name
``ErrorRejectAbortNack`` (or ``BaseException``, or the explicit PDU classes
``AbortPDU`` + ``ErrorPDU`` + ``RejectPDU``). ``guarded_request`` itself is
the single sanctioned wrapper and is exempt by name. Calls to
``guarded_request(...)`` are not ``.request`` attribute calls, so they never
match.

There is no baseline: the tree is clean, so the allowed set is empty. If a
site truly needs a bare request, fix it with ``guarded_request`` instead.
"""

from __future__ import annotations

import ast
import pathlib

from tests._ast_safe import safe_parse

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
BACNET_ROOT = REPO_ROOT / "src" / "oida" / "protocols" / "bacnet"

# The wrapper that owns the BaseException handling.
EXEMPT_FUNCTIONS = {("constants.py", "guarded_request")}
_PDU_TRIO = {"AbortPDU", "ErrorPDU", "RejectPDU"}


def _handler_names(handler: ast.ExceptHandler) -> set[str]:
    if handler.type is None:
        return {"BaseException"}  # bare except catches BaseException
    text = ast.unparse(handler.type)
    names = {n.id for n in ast.walk(handler.type) if isinstance(n, ast.Name)}
    names |= {n.attr for n in ast.walk(handler.type) if isinstance(n, ast.Attribute)}
    # types['ErrorRejectAbortNack'] style lookups
    names |= {
        n.value
        for n in ast.walk(handler.type)
        if isinstance(n, ast.Constant) and isinstance(n.value, str)
    }
    if "ErrorRejectAbortNack" in text:
        names.add("ErrorRejectAbortNack")
    return names


def _handlers_cover_nack(names: set[str]) -> bool:
    return bool(names & {"ErrorRejectAbortNack", "BaseException"} or _PDU_TRIO <= names)


def find_unguarded_requests(source: str, rel: str) -> list[str]:
    """``rel:function:lineno`` of each ``.request(`` call lacking a nack handler."""
    tree = safe_parse(source)
    parent: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent[child] = node
    bad: list[str] = []
    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "request"
        ):
            continue
        guarded = False
        func = "<module>"
        cur: ast.AST = node
        while cur in parent:
            child, cur = cur, parent[cur]
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
                func = cur.name
                break
            if isinstance(cur, ast.Try) and child in cur.body:
                names: set[str] = set()
                for h in cur.handlers:
                    names |= _handler_names(h)
                if _handlers_cover_nack(names):
                    guarded = True
                    break
        if not guarded and (rel, func) not in EXEMPT_FUNCTIONS:
            bad.append(f"{rel}:{func}:{node.lineno}")
    return sorted(bad)


def _scan_tree() -> list[str]:
    out: list[str] = []
    for py in sorted(BACNET_ROOT.rglob("*.py")):
        if "__pycache__" in py.parts:
            continue
        rel = py.relative_to(BACNET_ROOT).as_posix()
        out.extend(find_unguarded_requests(py.read_text(encoding="utf-8"), rel))
    return out


def test_bacnet_requests_are_guarded():
    bad = _scan_tree()
    assert not bad, (
        "Unguarded bacnet `.request(` (ErrorRejectAbortNack is a BaseException "
        "and escapes `except Exception`). Use `await guarded_request(app, req, "
        "timeout)` from bacnet/constants.py or add an ErrorRejectAbortNack "
        "handler:\n  " + "\n  ".join(bad)
    )


def test_detector_flags_bare_and_accepts_guarded():
    bare = "async def f(app, r):\n    try:\n        await app.request(r)\n    except Exception:\n        pass\n"
    assert find_unguarded_requests(bare, "x.py")
    ok = bare.replace("except Exception", "except (Exception, ErrorRejectAbortNack)")
    assert not find_unguarded_requests(ok, "x.py")
    pdu = bare.replace("except Exception", "except (AbortPDU, ErrorPDU, RejectPDU, Error)")
    assert not find_unguarded_requests(pdu, "x.py")
    wrapped = "async def f(app, r):\n    await guarded_request(app, r)\n"
    assert not find_unguarded_requests(wrapped, "x.py")
