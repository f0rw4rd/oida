"""Raw ICMP/IGMP sockets: the kernel does not fix the checksum."""

import struct
from unittest.mock import MagicMock, patch

import pytest

from oida.fuzz.core.connections.raw_socket import RawSocketConnection

ICMP_ECHO = struct.pack(">BBHHH", 8, 0, 0, 0x1234, 1) + b"abcd"
IGMP_QUERY = b"\x11\x00\x00\x00\xe0\x00\x00\x01"
ODD_LEN = b"\x08\x00\x00\x00abc"


def _sum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    t = sum(struct.unpack(f">{len(data) // 2}H", data))
    while t >> 16:
        t = (t & 0xFFFF) + (t >> 16)
    return t


def _sent(protocol, pkt, **kw):
    with patch("oida.fuzz.core.connections.raw_socket.socket.socket") as ctor:
        sock = MagicMock()
        ctor.return_value = sock
        c = RawSocketConnection("127.0.0.1", protocol=protocol, **kw)
        c.open()
        c.send(pkt)
        return sock.sendto.call_args[0][0]


@pytest.mark.parametrize("proto", ["icmp", "igmp"])
@pytest.mark.parametrize("pkt", [ICMP_ECHO, IGMP_QUERY, ODD_LEN])
def test_fix_checksum_makes_message_valid(proto, pkt):
    out = _sent(proto, pkt, fix_checksum=True)
    assert _sum(out) == 0xFFFF
    assert out[:2] == pkt[:2] and out[4:] == pkt[4:]


@pytest.mark.parametrize("proto", ["icmp", "igmp"])
def test_default_leaves_bytes_untouched_for_checksum_fuzzing(proto):
    pkt = b"\x08\x00\xde\xad\x00\x01\x00\x02"
    assert _sent(proto, pkt) == pkt


def _l2_conn():
    with patch("oida.fuzz.core.connections.raw_socket.socket.socket") as ctor:
        sock = MagicMock()
        ctor.return_value = sock
        c = RawSocketConnection("lo", protocol="l2", interface="lo")
        c.open()
        return c, sock


def test_l2_open_ignores_outgoing_frames():
    _, sock = _l2_conn()
    args = [call.args for call in sock.setsockopt.call_args_list]
    assert (263, 23, 1) in args


def test_l2_open_survives_old_kernel_without_ignore_outgoing():
    with patch("oida.fuzz.core.connections.raw_socket.socket.socket") as ctor:
        sock = MagicMock()
        sock.setsockopt.side_effect = OSError(92, "Protocol not available")
        ctor.return_value = sock
        c = RawSocketConnection("lo", protocol="l2", interface="lo")
        c.open()
        assert c._sock is sock


def test_l2_recv_drops_own_outgoing_frame():
    c, sock = _l2_conn()
    own, reply = b"\xaa" * 20, b"\xbb" * 20
    sock.recvfrom.side_effect = [
        (own, ("lo", 0x88B8, 4, 1, b"\x00" * 6)),  # PACKET_OUTGOING
        (reply, ("lo", 0x88B8, 0, 1, b"\x00" * 6)),  # PACKET_HOST
    ]
    assert c.recv() == reply
    assert c.effectiveness["replies"] == 1
    assert c.effectiveness["bytes_recv"] == len(reply)
