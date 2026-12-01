"""Regression tests from the fuzz-protocols review (MMS/TASE.2 association, ICMPv6 framed checksum)."""

import pytest

from oida.fuzz.protocols.mms import COTPHandshakeMixin, apply_cotp_handshake

# ---------------------------------------------------------------------------
# MMS / TASE.2: per-case connection must associate (session CONNECT + AARQ)
# ---------------------------------------------------------------------------

CC = bytes.fromhex("0300000b06d00001000000")
# TPKT + COTP DT + session ACCEPT (0x0e) ... ACSE AARE (0x61)
AARE = bytes.fromhex("0300001002f0800e0605061301610230")
REFUSE = bytes.fromhex("0300000c02f0800c0206000a")


class _FakeSock:
    def __init__(self, init_reply):
        self.sent = []
        self._rx = bytearray()
        self.init_reply = init_reply

    def sendall(self, b):
        b = bytes(b)
        self.sent.append(b)
        if b[4:6] == b"\x11\xe0":
            self._rx += CC
        elif b[4:7] == b"\x02\xf0\x80" and b[7:8] == b"\x0d":
            self._rx += self.init_reply

    def recv(self, n):
        out = bytes(self._rx[:n])
        del self._rx[:n]
        return out


class _Base:
    reply = AARE
    closed = False

    def open(self):
        self._sock = _FakeSock(self.reply)

    def close(self):
        self.closed = True


class _Conn(COTPHandshakeMixin, _Base):
    pass


class _RefusingConn(_Conn):
    reply = REFUSE


def test_fuzz_connection_completes_mms_association():
    c = _Conn()
    c.open()
    dts = [p for p in c._sock.sent if p[4:7] == b"\x02\xf0\x80"]
    assert any(p[7:8] == b"\x0d" for p in dts), "no session CONNECT/AARQ sent after CC"


def test_fuzz_connection_rejected_association_raises():
    c = _RefusingConn()
    with pytest.raises(ConnectionError):
        c.open()
    assert c.closed


def test_apply_handshake_sends_given_initiate_packet():
    pkt = bytes.fromhex("0300000a02f0800d0000")
    c = _Conn()
    assert apply_cotp_handshake(c, pkt) is c
    c.open()
    assert pkt in c._sock.sent


def test_apply_handshake_leaves_mock_connections_alone():
    c = _Base()
    assert apply_cotp_handshake(c, b"x") is c
    assert not isinstance(c, COTPHandshakeMixin)


def _fuzzer(cls, proto_opts=None):
    from oida.fuzz.core.config import FuzzerConfig, ProtocolType
    from oida.fuzz.core.connections import MockConnectionFactory

    cfg = FuzzerConfig(
        target_ip="127.0.0.1", target_port=102, protocol_type=ProtocolType.TCP, enumerate=False
    )
    cfg.log_session = False
    cfg.console_output = False
    cfg.skip_pre_send_checks = True
    cfg.web_interface = False
    return cls(config=cfg, connection_factory=MockConnectionFactory())


@pytest.mark.parametrize("which", ["mms", "tase2"])
def test_fuzzers_hand_their_initiate_to_the_connection(which, monkeypatch):
    """_create_socket passes the protocol's Initiate packet to the handshake."""
    from oida.fuzz.protocols import mms as mms_mod
    from oida.fuzz.protocols import tase2 as tase2_mod

    seen = {}

    def fake_apply(conn, initiate_packet=None):
        seen["pkt"] = initiate_packet
        return conn

    monkeypatch.setattr(mms_mod, "apply_cotp_handshake", fake_apply)
    monkeypatch.setattr(tase2_mod, "apply_cotp_handshake", fake_apply)
    if which == "mms":
        f = _fuzzer(mms_mod.MMSFuzzer)
    else:
        f = _fuzzer(tase2_mod.TASE2Fuzzer)
    f._create_socket()
    pkt = seen["pkt"]
    assert pkt is not None and pkt[4:8] == b"\x02\xf0\x80\x0d"
