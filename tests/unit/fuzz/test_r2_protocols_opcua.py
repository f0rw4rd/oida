"""Round-2 regressions for the OPC UA per-case handshake.

1. The handshake OPN carries SequenceNumber 1, so the first MSG after it must
   carry 2; strict servers (asyncua, open62541) close the channel otherwise.
2. In use_session mode the asyncua AuthenticationToken belongs to a session on
   another channel; the fuzz connection must create its own session.
"""

import struct

from oida.fuzz.protocols.opcua import OPCUAFuzzer
from oida.fuzz.core.connections import MockConnectionFactory
from tests.unit.fuzz.offline_fuzzer import _make_config


def _opn_response(channel=7, token=9):
    body = struct.pack("<I", channel)
    uri = b"http://opcfoundation.org/UA/SecurityPolicy#None"
    body += struct.pack("<I", len(uri)) + uri + struct.pack("<ii", -1, -1)
    body += struct.pack("<II", 1, 1)
    body += bytes([1, 0]) + struct.pack("<H", 449)
    body += struct.pack("<QII", 0, 1, 0) + b"\x00" + struct.pack("<i", 0) + b"\x00\x00\x00"
    body += struct.pack("<I", 0)  # ServerProtocolVersion
    body += struct.pack("<IIIQI", channel, token, 0, 0, 3600000)
    body += struct.pack("<i", -1)
    return b"OPNF" + struct.pack("<I", 8 + len(body)) + body


def _create_session_response(auth=b"\x01\x00\xe8\x03"):
    body = struct.pack("<IIII", 7, 9, 2, 2) + bytes([1, 0]) + struct.pack("<H", 464)
    body += struct.pack("<QII", 0, 1, 0) + b"\x00" + struct.pack("<i", 0) + b"\x00\x00\x00"
    body += b"\x01\x00\x01\x00" + auth  # SessionId, AuthenticationToken
    return b"MSGF" + struct.pack("<I", 8 + len(body)) + body


class FakeTarget:
    def __init__(self, replies):
        self.replies = list(replies)
        self.sent = []
        self._target_connection = None

    def send(self, data):
        self.sent.append(bytes(data))

    def recv(self, n=65536):
        return self.replies.pop(0) if self.replies else b""


def _fuzzer():
    return OPCUAFuzzer(config=_make_config(), connection_factory=MockConnectionFactory())


def _node(f, name):
    return next(n for n in f.session.nodes.values() if getattr(n, "name", None) == name)


def test_first_msg_after_handshake_has_sequence_number_2():
    f = _fuzzer()
    # Earlier cases and _handshake_level renders already advanced the counter.
    for _ in range(40):
        f._next_sequence_number()
    node = _node(f, "OPCUA_GetEndpoints")  # builds the session graph (lazy) first
    t = FakeTarget([b"ACKF" + bytes(24), _opn_response()])
    f._perform_handshake(t, f._HANDSHAKE_CHANNEL)
    data = bytes(node.render())
    seq, req = struct.unpack_from("<II", data, 16)
    assert (seq, req) == (2, 2)


def test_use_session_creates_session_on_fresh_channel():
    f = _fuzzer()
    read = _node(f, "OPCUA_Read")
    f.use_session = True
    f.auth_token = b"\x01\x00\x99\x99"  # token of asyncua's session on another channel
    new = b"\x01\x00\xe8\x03"
    t = FakeTarget([b"ACKF" + bytes(24), _opn_response(), _create_session_response(new), b"MSGF"])
    f._perform_handshake(t, f._HANDSHAKE_CHANNEL)
    assert f.auth_token == new
    assert len(t.sent) == 4  # HEL, OPN, CreateSession, ActivateSession
    assert new in t.sent[3]
    assert b"\x99\x99" not in t.sent[3]
    msg = bytes(read.render())
    assert new in msg


def test_handshake_level_probe_does_not_consume_counters():
    f = _fuzzer()
    node = _node(f, "OPCUA_GetEndpoints")
    mgr = f._state_context.get_sequence_manager("opcua")
    before = (mgr.get("sequence_number"), mgr.get("request_id"))
    f._handshake_level(node)
    assert (mgr.get("sequence_number"), mgr.get("request_id")) == before
