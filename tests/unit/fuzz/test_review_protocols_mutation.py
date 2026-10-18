"""Regression tests for MutationFuzzer save_mutations mode."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from oida.fuzz.protocols.mutation import MutationFuzzer

BLOB = b"AB\n\x00\x01\r\nCD\n\n"


def _run(tmp_path, save):
    opts = {"mutation_count": 3, "save_mutations": save}
    fz = object.__new__(MutationFuzzer)
    fz.config = SimpleNamespace(
        get_option=lambda k, d=None: opts.get(k, d),
        session_filename=str(tmp_path / "sess.db"),
    )
    fz.log = MagicMock()
    fz.mutation_dir = None
    fz._session = MagicMock()
    fz._load_seeds = lambda: [b"seed"]
    with patch("oida.fuzz.protocols.mutation.NativeRadamsaMutator") as m:
        m.return_value.mutate.return_value = BLOB
        fz._define_protocol()
    req = fz._session.connect.call_args[0][0]
    return fz, req


def _prim(req):
    return req.stack[0] if hasattr(req, "stack") else req.children[0]


def test_save_mutations_sends_whole_blobs(tmp_path):
    fz, req = _run(tmp_path, True)
    values = [m[0].value for m in _prim(req).get_mutations()]
    assert values and all(v == BLOB for v in values)
    saved = sorted(fz.mutation_dir.glob("mutation_*.bin"))
    assert len(saved) == 3
    assert saved[0].read_bytes() == BLOB


def test_save_mutations_baseline_is_seed(tmp_path):
    _, req = _run(tmp_path, True)
    assert _prim(req).original_value() == b"seed"
