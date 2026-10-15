"""Outer framing/length fields must stay valid across every mutation.

The fuzzers below used to hard-code (or mis-size) the enclosing framing so a
real server dropped the frame before the targeted parser saw the mutated field.
These tests render the baseline plus real mutations and assert the OUTER
lengths equal the actual byte lengths.  Deliberate length-lie requests are not
asserted here.
"""

import itertools
import struct

import pytest
from boofuzz.mutation_context import MutationContext

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS

MAX_MUTATIONS = 60


def _build(proto: str, port: int, **opts):
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=port,
        protocol_type=ProtocolType.TCP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    return PROTOCOL_FUZZERS[proto](
        config=config, connection_factory=MockConnectionFactory(), **opts
    )


def _node(fz, name):
    return next(n for n in fz.session.nodes.values() if getattr(n, "name", "") == name)


def _renders(node, limit=MAX_MUTATIONS):
    """Default render followed by up to ``limit`` mutated renders."""
    yield "default", node.render()
    for mutation in itertools.islice(node.get_mutations(), limit):
        yield repr(mutation)[:80], node.render(MutationContext(mutation))


def _ber_len(data: bytes, pos: int):
    """Decode a BER definite length at pos -> (value, next_pos); assert it is valid."""
    first = data[pos]
    if first < 0x80:
        return first, pos + 1
    n = first & 0x7F
    assert 1 <= n <= 4, f"invalid BER length-of-length 0x{first:02x}"
    val = int.from_bytes(data[pos + 1 : pos + 1 + n], "big")
    assert val >= 0x80, "non-minimal BER length"
    return val, pos + 1 + n


def _expect_tlv(data: bytes, pos: int, tag: int):
    """Assert a TLV with ``tag`` starts at pos and its length fits; return (content_start, end)."""
    assert data[pos] == tag, f"expected tag 0x{tag:02x} at {pos}, got 0x{data[pos]:02x}"
    length, start = _ber_len(data, pos + 1)
    assert start + length <= len(data), f"TLV 0x{tag:02x} overruns frame"
    return start, start + length


# --------------------------------------------------------------------------
# TASE.2
# --------------------------------------------------------------------------
TASE2_ATTACKS = [
    "TASE2_BER_Length_Attack",
    "TASE2_ObjectName_Overflow",
    "TASE2_TransferSet_Malformed",
    "TASE2_InvokeID_Boundary",
    "TASE2_BilateralTable_Malformed",
    "TASE2_MMS_Service_Boundary",
]


def _assert_osi_data_frame(data: bytes):
    """TPKT | 02 f0 80 | 01 00 01 00 | 61 { 30 { 02 01 03  a0 { MMS } } } fully consistent."""
    assert data[:2] == b"\x03\x00"
    assert struct.unpack(">H", data[2:4])[0] == len(data), "TPKT length != frame length"
    assert data[4:7] == b"\x02\xf0\x80", "COTP DT missing"
    assert data[7:11] == b"\x01\x00\x01\x00", "session GT/DT missing"
    start, end = _expect_tlv(data, 11, 0x61)
    assert end == len(data), "presentation 0x61 length != remaining bytes"
    start, end = _expect_tlv(data, start, 0x30)
    assert end == len(data), "PDV-list 0x30 length != remaining bytes"
    assert data[start : start + 3] == b"\x02\x01\x03"
    start, end = _expect_tlv(data, start + 3, 0xA0)
    assert end == len(data), "single-ASN1-type [0] length != remaining bytes"
    assert end > start, "empty MMS body"


@pytest.mark.parametrize("name", TASE2_ATTACKS)
def test_tase2_attack_requests_reach_mms_layer(name):
    fz = _build("tase2", 102)
    node = _node(fz, name)
    n = 0
    for label, data in _renders(node):
        try:
            _assert_osi_data_frame(data)
        except AssertionError as exc:
            raise AssertionError(f"{name} [{label}]: {exc}") from exc
        n += 1
    assert n >= 3
