"""Regression tests from the fuzz-protocols review (MMS/TASE.2 association, ICMPv6 framed checksum)."""

import struct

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


# ---------------------------------------------------------------------------
# ICMPv6 framed mode: baseline requests need a real RFC 8200 s8.1 checksum
# ---------------------------------------------------------------------------


def _ck(src, dst, m):
    m = bytearray(m)
    m[2:4] = b"\0\0"
    d = src + dst + struct.pack(">I", len(m)) + b"\0\0\0\x3a" + bytes(m)
    if len(d) % 2:
        d += b"\0"
    t = sum((d[i] << 8) + d[i + 1] for i in range(0, len(d), 2))
    t = (t >> 16) + (t & 0xFFFF)
    t += t >> 16
    return ~t & 0xFFFF


def _icmp_nodes(framed):
    from oida.fuzz.core.config import FuzzerConfig, ProtocolType
    from oida.fuzz.core.connections import MockConnectionFactory
    from oida.fuzz.protocols.icmpv6 import ICMPv6Fuzzer

    cfg = FuzzerConfig(
        target_ip="fe80::2", target_port=0, protocol_type=ProtocolType.ICMPV6, enumerate=False
    )
    cfg.log_session = False
    cfg.console_output = False
    cfg.skip_pre_send_checks = True
    cfg.web_interface = False
    cfg.protocol_options = {"source_ip": "fe80::1", "dest_ip": "fe80::2"}
    if framed:
        cfg.protocol_options["include_ethernet"] = True
    f = ICMPv6Fuzzer(config=cfg, connection_factory=MockConnectionFactory())
    return {n.name: n for n in f.session.nodes.values() if n is not f.session.root}


def _valid(frame):
    ip = frame[14:]
    src, dst, m = ip[8:24], ip[24:40], ip[40:]
    return struct.unpack(">H", m[2:4])[0] == _ck(src, dst, m)


@pytest.mark.parametrize("name", ["ICMPv6_Quick_Coverage", "ICMPv6_Option_Length_Attack"])
def test_framed_baseline_has_valid_checksum(name):
    assert _valid(bytes(_icmp_nodes(True)[name].render()))


@pytest.mark.parametrize("name", ["ICMPv6_Quick_Coverage", "ICMPv6_Malformed"])
def test_framed_group_values_have_valid_checksum(name):
    """Every Group value (not just the default render) carries a valid checksum."""
    req = _icmp_nodes(True)[name]
    seen = 0
    for _ in req.get_mutations():
        seen += 1
        assert _valid(bytes(req.render())), f"{name} mutation {seen} has a bad checksum"
    assert seen >= 7


def test_kernel_mode_group_values_keep_zero_checksum():
    """Kernel (non-framed) mode is unchanged: the kernel fills the checksum."""
    d = bytes(_icmp_nodes(False)["ICMPv6_Quick_Coverage"].render())
    assert d[2:4] == b"\x00\x00"
