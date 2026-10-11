"""The pure-Python HART-IP mock must speak spec HART-IP (no docker needed).

The mock packed its header as ">BBHBBH" (MessageID and Status read as one
16-bit id, 8-bit sequence) with a ByteCount that left out the 8-byte header.
Its own integration test used the same layout, so nothing noticed: tshark
flagged every reply malformed, Session Close / Keep Alive went unanswered,
and hartip-py over TCP (framed by ByteCount) read every reply 8 bytes short.
Replies are checked here against hartip-py's spec parser.
"""

import importlib.util
import struct
from pathlib import Path

import pytest

MOCK = Path(__file__).resolve().parents[3] / "docker/mocks/services/hart/mock/hart_server.py"


@pytest.fixture(scope="module")
def mock():
    spec = importlib.util.spec_from_file_location("oida_hart_pymock", MOCK)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def server(mock):
    return mock.HARTIPServer()


def _request(msg_id, body=b"", sequence=0x1234):
    return struct.pack(">BBBBHH", 1, 0, msg_id, 0, sequence, 8 + len(body)) + body


def _pdu(command):
    pdu = bytes([0x02, 0x00, command, 0x00])
    checksum = 0
    for b in pdu:
        checksum ^= b
    return pdu + bytes([checksum])


def test_header_round_trip_is_spec_layout(mock):
    raw = mock.HARTIPHeader(1, 1, 3, 0, 0x1234, 11).pack()
    assert raw == bytes.fromhex("0101030012340013")  # ByteCount 0x13 = 8 + 11
    hdr = mock.HARTIPHeader.unpack(raw)
    assert (hdr.msg_id, hdr.status, hdr.sequence, hdr.payload_len) == (3, 0, 0x1234, 11)


@pytest.mark.parametrize(
    "msg_id,body",
    [(0, b"\x01\x00\x00\x75\x30"), (1, b""), (2, b""), (3, None)],
    ids=["session_init", "session_close", "keep_alive", "pass_through"],
)
def test_every_message_type_gets_a_spec_reply(server, msg_id, body):
    hartip = pytest.importorskip("hartip.protocol")
    reply = server.process_request(_request(msg_id, _pdu(0) if body is None else body))
    assert reply, f"no reply to message id {msg_id}"
    hdr = hartip.HARTIPHeader.parse(reply[:8])
    assert hdr.byte_count == len(reply)
    assert (hdr.msg_id, hdr.sequence) == (msg_id, 0x1234)
