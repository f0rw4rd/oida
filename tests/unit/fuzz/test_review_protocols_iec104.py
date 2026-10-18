"""Regression tests for IEC 104 fuzzer review findings (rendered wire bytes)."""

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections.base import MockConnectionFactory
from oida.fuzz.protocols.iec104 import IEC104Fuzzer


def _render_all(options=None, enabled=None):
    cfg = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=2404,
        protocol_type=ProtocolType.TCP,
        protocol_options=options or {},
        enabled_requests=enabled,
    )
    f = IEC104Fuzzer(cfg, connection_factory=MockConnectionFactory())
    return {n.name: bytes(n.render()) for n in f.session.nodes.values() if hasattr(n, "render")}


@pytest.fixture(scope="module")
def full():
    return _render_all({"enable_file_transfer": True})


def test_invalid_seqnum_is_well_formed_i_frame():
    d = _render_all(enabled=["IEC104_Sequence_Attacks"])["ATTACK_InvalidSeqNum"]
    assert d[0] == 0x68
    assert d[1] == len(d) - 2
    assert d[2] & 0x01 == 0  # I-format, so N(S)/N(R) are actually checked
    assert d[4] & 0x01 == 0


def test_common_address_option_reaches_ordinary_asdus():
    out = _render_all({"common_address": 7})
    for name in ("M_SP_NA_1", "C_SC_NA_1", "C_IC_NA_1", "ATTACK_WrongCOT"):
        if name in out:
            assert out[name][10:12] == b"\x07\x00", name
    assert out["ATTACK_WrongCOT"][10:12] == b"\x07\x00"


def test_common_address_default_unchanged_and_not_leaked():
    _render_all({"common_address": 7})
    assert _render_all()["ATTACK_WrongCOT"][10:12] == b"\x01\x00"


@pytest.mark.parametrize(
    "name",
    [
        "ATTACK_MaxPayload",
        "FILE_ATTACK_OversizedName",
        "FILE_ATTACK_PathTraversal",
        "FILE_ATTACK_InvalidOp",
    ],
)
def test_apci_length_not_wrapped(full, name):
    d = full[name]
    assert len(d) - 2 <= 253
    assert d[1] == len(d) - 2


def test_file_transfer_layouts_and_cot(full):
    # (name, type id, element octets after the 3-octet IOA)
    spec = {
        "FILE_Ready": (120, 6),  # NOF+LOF(3)+FRQ
        "FILE_SectionReady": (121, 7),  # NOF+NOS+LOF(3)+SRQ
        "FILE_CallFile": (122, 4),  # NOF+NOS+SCQ
        "FILE_LastSection": (123, 5),  # NOF+NOS+LSQ+CHS
        "FILE_Ack": (124, 4),  # NOF+NOS+AFQ
        "FILE_Directory": (126, 13),  # NOF+LOF(3)+SOF+CP56Time2a
    }
    for name, (tid, n) in spec.items():
        d = full[name]
        assert d[6] == tid, name
        assert int.from_bytes(d[8:10], "little") == 13, name  # COT file transfer
        assert len(d) - 15 == n, (name, len(d))
