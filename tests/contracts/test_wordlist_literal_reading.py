"""Fleet guard: protocols must not hand-roll wordlist line reading.

A hand-rolled ``for line in f: line.strip()`` / ``startswith("#")`` over an
open file silently drops space-padded passwords and '#'-prefixed entries.
Operator wordlists go through ``oida.utils.wordlist.read_wordlist_lines``
(or ``login_scanner.load_passwords`` / ``default_credentials.parse_credential_input``).

The allowlist below holds readers of NON-credential files (topics, CAN
frames, device maps, ...) where stripping or '#' comments are the format.
"""

import ast
from pathlib import Path

PROTOCOLS = Path(__file__).resolve().parents[2] / "src" / "oida" / "protocols"

# "relative/path.py": reason it is not a credential wordlist
ALLOWED = {
    "mqtt/scanner.py": "topic filter file ('#' is a topic, handled explicitly)",
    "mqtt/mixins/topic_discovery.py": "topic list file, not credentials",
    "knx/bcu.py": "BCU memory dump, not credentials",
    "can/cli_runner.py": "candump frame log, not credentials",
    "modbus/validate_maps.py": "register map files, not credentials",
    "modbus/decoder.py": "register map files, not credentials",
}


def _is_open_call(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "open"


def _hand_rolled_readers(tree: ast.AST):
    """Yield line numbers of loops over an open() handle that strip lines."""
    for w in ast.walk(tree):
        if not isinstance(w, ast.With):
            continue
        handles = {
            item.optional_vars.id
            for item in w.items
            if _is_open_call(item.context_expr) and isinstance(item.optional_vars, ast.Name)
        }
        if not handles:
            continue
        for node in ast.walk(w):
            iters = []
            if isinstance(node, ast.For):
                iters = [(node.iter, node.body)]
            elif isinstance(node, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
                iters = [(g.iter, [node.elt]) for g in node.generators]
            for it, body in iters:
                if not (isinstance(it, ast.Name) and it.id in handles):
                    continue
                for stmt in body:
                    for sub in ast.walk(stmt):
                        if (
                            isinstance(sub, ast.Call)
                            and isinstance(sub.func, ast.Attribute)
                            and sub.func.attr in ("strip", "lstrip", "rstrip", "startswith")
                        ):
                            yield node.lineno


def test_no_hand_rolled_wordlist_reading_in_protocols():
    offenders = []
    for path in sorted(PROTOCOLS.rglob("*.py")):
        rel = path.relative_to(PROTOCOLS).as_posix()
        if rel in ALLOWED:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        offenders += [f"{rel}:{ln}" for ln in _hand_rolled_readers(tree)]
    assert not offenders, (
        "hand-rolled line stripping over open() in protocol sources; use "
        "oida.utils.wordlist.read_wordlist_lines (literal lines) or add the "
        f"file to ALLOWED if it is not a credential wordlist: {offenders}"
    )
