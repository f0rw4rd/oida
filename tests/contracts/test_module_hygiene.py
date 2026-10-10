"""Contract: every protocol package imports on a core-only install.

The fleet smoke-import promise (the CLI loads every registered protocol's
help even when extras are missing) is enforced statically: no UNGUARDED
module-scope import chain from a protocol's ``__init__`` may reach a
third-party library that lives in an optional extra. The two shipped
violations of this (bacnet state mixin's module-level ``import yaml``,
``utils.iface_info``'s module-level ``import psutil``) crashed
``import oida.protocols.bacnet`` / ``oida discovery`` on a bare
``pip install oida-ics`` with a raw ModuleNotFoundError instead of the
DependencyError + install hint every other missing-extra path raises.

Guarded means lexically inside a module-level ``if``/``try`` - the sanctioned
optional-dep shapes (hl7's ``if HL7APY_AVAILABLE: import ...``, dicom's
``try: from pynetdicom import AE / except ImportError: AE = None``). A heavy
import may also live at module scope in a module that is itself only imported
from function bodies (bacnet ``sc_link.py``) - that is the lazy-module
pattern, not a violation, so the check is reachability from ``__init__``,
not a flat scan.

Two rules:

1. **AST reachability**: from each protocol ``__init__``, BFS over unguarded
   module-scope imports; no reachable file may contain an unguarded
   module-scope import of an extra-only library.
2. **Runtime import**: every protocol package imports in this interpreter -
   catches what source-walking cannot see (module-scope attribute errors,
   cycles) and fails loudly in the dev env instead of waiting for a
   core-only CI job to exist.

The heavy set is derived from pyproject's ``[project.optional-dependencies]``
(not hand-maintained), so a new extra's library is guarded the day it is
declared. Non-protocol extras (dev/test/fuzz/docs, and serial = pyserial,
already core) are excluded.
"""

from __future__ import annotations

import ast
import importlib
import pathlib
import re
import unittest
from collections import deque

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11 has no stdlib tomllib
    import tomli as tomllib

from tests._ast_safe import safe_parse

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src"
PROTO_ROOT = SRC_ROOT / "oida" / "protocols"
PYPROJECT = REPO_ROOT / "pyproject.toml"

# Extras that are not "install this to get protocol X" - their libraries are
# not things a protocol module would lazily import at scan time.
_NON_PROTOCOL_EXTRAS = {"dev", "test", "all", "coverage", "fuzz", "docs", "astm", "serial"}

# Distribution name (PEP 503 normalized) -> actual import root(s). Only listed
# where they differ after normalization (case is folded at comparison, so
# BAC0 / DTLSSocket need no entry). Verified against each installed dist's
# top-level packages; TestHeavyRoots re-checks that against the env.
_DIST_TO_IMPORT: dict[str, str | tuple[str, ...]] = {
    "python-can": "can",
    "python-snap7": ("snap7", "s7"),
    "yadnp3": "opendnp3",
    "oida-pyshark": "pyshark",
    "hartip-py": "hartip",
    "profinet-py": "profinet",
    "pyiec61850-ng": "pyiec61850",
    "paho-mqtt": "paho",
    "pyyaml": "yaml",
    "scapy": "scapy",  # import root == dist root; explicit for the sanity assert
}

# Every import root that is NOT an optional extra: stdlib + core deps
# ([project.dependencies] = tqdm, manuf2, pyserial, termcolor - their
# importable names differ from the dist names).
_CORE_IMPORTS = {"tqdm", "manuf", "manuf2", "serial", "termcolor"}


def _normalize_dist(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _dist_import_roots(name: str) -> tuple[str, ...]:
    """Import roots a distribution provides, per _DIST_TO_IMPORT or its name."""
    normalized = _normalize_dist(name)
    mapped = _DIST_TO_IMPORT.get(normalized, normalized.replace("-", "_"))
    return (mapped,) if isinstance(mapped, str) else mapped


def _protocol_extra_dists() -> set[str]:
    """Distribution names declared in the protocol extras of pyproject."""
    with PYPROJECT.open("rb") as fh:
        extras = tomllib.load(fh)["project"]["optional-dependencies"]
    dists: set[str] = set()
    for extra, reqs in extras.items():
        if extra in _NON_PROTOCOL_EXTRAS:
            continue
        for req in reqs:
            if isinstance(req, str):
                name = re.split(r"[;<>=!~\[]", req)[0].strip()
                if name:
                    dists.add(name)
    return dists


def _heavy_roots() -> set[str]:
    """Import roots of every library shipped in a protocol extra."""
    roots: set[str] = set()
    for name in _protocol_extra_dists():
        roots.update(_dist_import_roots(name))
    roots -= _CORE_IMPORTS
    # TODO(#70): bacpypes3 rides in transitively via BAC0 and is not listed
    # in any extra, so it is not derived here. sc_link.py imports it at
    # module scope today and is safe only because nothing imports sc_link
    # at module scope; if that changes, add "bacpypes3" (and any other
    # transitively-pulled roots) to this set.
    return roots


def _module_scope_imports(tree: ast.AST) -> list[tuple[ast.AST, str, bool, tuple[str, ...]]]:
    """(node, module, guarded, names) for every module-scope import statement.

    ``module`` is the dotted path with relative levels as leading dots
    (``.mixins`` for ``from .mixins import X``); ``names`` are the
    from-imported names (empty for plain ``import``) - a name may denote a
    submodule (``from oida.utils import iface_info``), which the BFS resolves
    separately.

    ``guarded`` = lexically inside a module-level ``if``/``try`` block
    (body, orelse, handlers, finalbody) - the sanctioned optional-dep
    pattern. Imports in other module-level compound statements (``with``/
    ``for``/``while``/``match``) execute at import time but are treated as
    guarded when present - the only shapes the fleet uses are if/try, and a
    match-cased platform guard reads the same as if-guarded. Function/class
    bodies are not module scope; a function-level import is always fine and
    is not returned.
    """
    out: list[tuple[ast.AST, str, bool, tuple[str, ...]]] = []

    def visit(nodes: list[ast.stmt], guarded: bool) -> None:
        for node in nodes:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    out.append((node, alias.name, guarded, ()))
            elif isinstance(node, ast.ImportFrom):
                mod = "." * node.level + (node.module or "")
                out.append((node, mod, guarded, tuple(a.name for a in node.names)))
            elif isinstance(node, ast.If):
                visit(node.body, True)
                visit(node.orelse, True)
            elif isinstance(node, ast.Try):
                visit(node.body, True)
                for handler in node.handlers:
                    visit(handler.body, True)
                visit(node.orelse, True)
                visit(node.finalbody, True)
            elif isinstance(
                node, (ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While, ast.Match)
            ):
                # Executed at import time; visit as guarded rather than
                # silently dropping (a `match sys.platform:` import guard
                # reads the same as `if sys.platform == ...`).
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.stmt):
                        visit([child], True)

    visit(tree.body, False)  # type: ignore[arg-type]
    return out


def _local_target(module: str, importer: pathlib.Path) -> pathlib.Path | None:
    """Resolve an ``oida.*`` absolute or ``.relative`` import to a file."""
    if module.startswith("."):
        hops = len(module) - len(module.lstrip("."))
        rest = module.lstrip(".").replace(".", "/")
        base = importer.parent
        for _ in range(hops - 1):
            base = base.parent
        for cand in (base / rest).with_suffix(".py"), base / rest / "__init__.py":
            if cand.exists():
                return cand
        return None
    parts = module.split(".")
    if parts[0] != "oida":
        return None
    rel = SRC_ROOT.joinpath(*parts)
    for cand in rel.with_suffix(".py"), rel / "__init__.py":
        if cand.exists():
            return cand
    return None


def _reachable_files(init: pathlib.Path) -> set[pathlib.Path]:
    """Files reachable from ``init`` via unguarded module-scope imports."""
    seen = {init}
    queue: deque[pathlib.Path] = deque([init])
    while queue:
        f = queue.popleft()
        try:
            tree = safe_parse(f.read_text(encoding="utf-8"))
        except (SyntaxError, OSError):
            continue
        for _node, mod, guarded, names in _module_scope_imports(tree):
            if guarded:
                continue
            # `from . import cli_runner` has mod="." - a plain
            # f"{mod}.{name}" would double the leading dots (level-2).
            candidates = [mod]
            for name in names:
                if mod.rstrip("."):
                    candidates.append(f"{mod}.{name}")
                else:  # pure dots: `from . import x`, `from .. import y`
                    candidates.append(mod + name)
            for candidate in candidates:
                target = _local_target(candidate, f)
                if target and target not in seen:
                    seen.add(target)
                    queue.append(target)
    return seen


def _unguarded_chain_findings(init: pathlib.Path, heavy: set[str]) -> list[str]:
    """Heavy libs imported unguarded at module scope in ``init``'s unguarded subgraph."""
    findings: list[str] = []
    for f in sorted(_reachable_files(init)):
        try:
            tree = safe_parse(f.read_text(encoding="utf-8"))
        except (SyntaxError, OSError):
            continue
        rel = f.relative_to(REPO_ROOT).as_posix()
        for node, mod, guarded, _names in _module_scope_imports(tree):
            # heavy roots are PEP 503 lowercased; import statements are
            # case-sensitive (BAC0, DTLSSocket) - fold before comparing.
            if not guarded and mod.split(".")[0].lower() in heavy:
                findings.append(f"{rel}:{node.lineno} unguarded module-scope import of {mod!r}")
    return findings


class TestHeavyRoots(unittest.TestCase):
    def test_heavy_roots_derived_from_pyproject(self):
        """Vacuous-guard protection: the derived set must contain the known fleet."""
        roots = _heavy_roots()
        for expected in ("pymodbus", "snap7", "asyncua", "yaml", "psutil", "hl7apy", "can", "paho"):
            self.assertIn(expected, roots, f"pyproject-derived heavy set lost {expected!r}")
        for absent in ("tqdm", "serial", "termcolor", "boofuzz", "sqlalchemy", "sphinx"):
            self.assertNotIn(absent, roots, f"{absent!r} should not be heavy")

    def test_dist_import_roots_match_installed_top_levels(self):
        """Every installed extra dist's import roots must be in the heavy set.

        A dist whose import name differs from its distribution name and has
        no _DIST_TO_IMPORT entry (yadnp3 installs ``opendnp3``) derives a
        root nothing imports, so a module-scope import of the real name
        passes the guard. Read each installed dist's top-level packages and
        require them all. Uninstalled extras are skipped, not failed.
        """
        from importlib.metadata import PackageNotFoundError, distribution

        roots = _heavy_roots() | _CORE_IMPORTS
        missing: list[str] = []
        checked = 0
        for name in sorted(_protocol_extra_dists()):
            try:
                dist = distribution(name)
            except PackageNotFoundError:
                continue
            top = (dist.read_text("top_level.txt") or "").split()
            if not top:
                top = sorted(
                    {
                        f.parts[0].removesuffix(".py")
                        for f in dist.files or []
                        if f.parts
                        and f.parts[0] not in ("..", "__pycache__")
                        and not f.parts[0].endswith((".dist-info", ".data", ".pth", ".libs"))
                    }
                )
            checked += 1
            for mod in top:
                if mod.startswith("_") or "." in mod:
                    continue  # private C helpers (_yaml), vendored libs dirs
                if mod.lower() not in roots:
                    missing.append(f"{name} provides {mod!r}")
        if not checked:
            self.skipTest("no protocol extra installed")
        self.assertEqual(missing, [], "add these to _DIST_TO_IMPORT")

    def test_guard_flags_a_synthetic_opendnp3_import(self):
        """Negative check: a module-scope ``import opendnp3`` must be flagged."""
        import tempfile
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init = root / "__init__.py"
            init.write_text("import opendnp3\n", encoding="utf-8")
            with patch(f"{__name__}.REPO_ROOT", root):
                findings = _unguarded_chain_findings(init, _heavy_roots())
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("'opendnp3'", findings[0])


class TestNoUnguardedHeavyChain(unittest.TestCase):
    """Rule 1: no unguarded chain from a protocol __init__ reaches a heavy lib."""

    def test_no_unguarded_chain_reaches_heavy_from_any_init(self):
        heavy = _heavy_roots()
        findings: list[str] = []
        for init in sorted(PROTO_ROOT.glob("*/__init__.py")):
            if init.parent.name.startswith("_"):
                continue
            findings.extend(_unguarded_chain_findings(init, heavy))
        self.assertEqual(
            findings,
            [],
            "an unguarded import chain from a protocol __init__ reaches an "
            "extra-only library - on a core-only install that package fails "
            "to import with a raw ModuleNotFoundError instead of a "
            "DependencyError + install hint (the bacnet/yaml and "
            "discovery/psutil bug class):\n" + "\n".join(findings),
        )


class TestNoDirectPrint(unittest.TestCase):
    """Rule 2: no bare print() anywhere in protocol sources.

    Output discipline: the logger (ics_logger) and export_utils own all
    operator-visible output, including --json runs where a stray print()
    corrupts the JSON stream on stdout. Bare-name calls only; a method
    named .print on some object is not builtin print.
    """

    def test_no_direct_print_in_protocols(self):
        findings: list[str] = []
        for py in sorted(PROTO_ROOT.rglob("*.py")):
            if "__pycache__" in py.parts:
                continue
            try:
                tree = safe_parse(py.read_text(encoding="utf-8"))
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "print"
                ):
                    findings.append(f"{py.relative_to(REPO_ROOT).as_posix()}:{node.lineno} print()")
        self.assertEqual(
            findings,
            [],
            "protocol sources must not call print() directly; route output "
            "through the logger or export_utils:\n" + "\n".join(findings),
        )


class TestProtocolPackagesImport(unittest.TestCase):
    """Rule 2: every protocol package imports in THIS interpreter (dev = all extras)."""

    def test_every_protocol_package_imports(self):
        errors = []
        for init in sorted(PROTO_ROOT.glob("*/__init__.py")):
            name = init.parent.name
            if name.startswith("_"):
                continue
            try:
                importlib.import_module(f"oida.protocols.{name}")
            except Exception as e:  # noqa: BLE001 - collect all, report together
                errors.append(f"oida.protocols.{name}: {e!r}")
        self.assertEqual(errors, [], "protocol packages that fail to import: " + "; ".join(errors))


if __name__ == "__main__":
    unittest.main()
