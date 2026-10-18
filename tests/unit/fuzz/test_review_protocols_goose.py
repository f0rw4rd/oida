"""Regression tests for GOOSE goosePdu length framing."""

import struct

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols.goose import GOOSEFuzzer

pytestmark = pytest.mark.core

FRAMED = [
    "GOOSE_NumDatSetEntries_Lie",
    "GOOSE_AllData_TypeConfusion",
    "GOOSE_StNum_SqNum_Boundary",
]


def _fuzzer():
    config = FuzzerConfig(
        target_ip="00:00:00:00:00:00",
        target_port=0,
        protocol_type=ProtocolType.RAW,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    config.protocol_options = {"dst_mac": "01:0c:cd:01:00:01", "src_mac": "aa:bb:cc:dd:ee:ff"}
    return GOOSEFuzzer(config=config, connection_factory=MockConnectionFactory())


def _ber_len(buf, i):
    if buf[i] < 0x80:
        return buf[i], 1
    n = buf[i] & 0x7F
    return int.from_bytes(buf[i + 1 : i + 1 + n], "big"), 1 + n


@pytest.mark.parametrize("name", FRAMED)
def test_declared_lengths_cover_fields_under_test(name):
    """The declared goosePdu length must reach the field each case fuzzes.

    Previously these three cases hard-coded a 48-byte placeholder goosePdu
    length while their actual fields (through numDatSetEntries/allData or
    stNum/sqNum) ran well past byte 48, so a decoder bounding the PDU by its
    declared length would never reach the fuzzed field.
    """
    fuzzer = _fuzzer()
    request = next(node for node in fuzzer.session.nodes.values() if node.name == name)
    frame = bytes(request.render())

    hdr = 14  # Ethernet II header (dst 6 + src 6 + EtherType 2)
    goose_length = struct.unpack(">H", frame[hdr + 2 : hdr + 4])[0]
    assert goose_length == len(frame) - hdr, "GOOSE header Length must cover the whole frame"

    assert frame[hdr + 8] == 0x61, "goosePdu BER tag"
    declared_pdu_len, len_bytes = _ber_len(frame, hdr + 9)
    body_len = len(frame) - (hdr + 9 + len_bytes)
    assert declared_pdu_len == body_len, (
        f"{name}: declared goosePdu length {declared_pdu_len} must cover all "
        f"{body_len} bytes of fields, including the one under test"
    )
