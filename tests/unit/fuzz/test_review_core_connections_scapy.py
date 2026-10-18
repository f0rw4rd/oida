"""Regression tests for ScapyRawConnection (review findings)."""

import struct

import pytest
from boofuzz import exception as bz

from tests.service_gate import require_import

scapy_all = require_import("scapy.all")

from oida.fuzz.core.connections.scapy import ScapyRawConnection  # noqa: E402


def _open(host="10.0.0.2"):
    conn = ScapyRawConnection(host=host, port=80, source_ip="10.0.0.1")
    conn.open()
    conn.sent = []
    conn.scapy_send = lambda pkt, *a, **k: conn.sent.append(pkt)
    return conn


def _hdr(dataoff_words, chksum=0x1234):
    return struct.pack(">HHIIBBHHH", 1234, 80, 1, 0, dataoff_words << 4, 2, 8192, chksum, 0)


@pytest.mark.parametrize(
    "opts",
    [
        bytes([2, 50, 0, 0, 0, 0, 0, 0]),  # MSS with len 50
        bytes([3, 0, 0, 0, 0, 0, 0, 0]),  # kind 3 len 0
        bytes([8, 1, 0, 0, 0, 0, 0, 0]),  # kind 8 len 1
        bytes([5, 3]) + bytes(range(1, 14)) + b"\x00",  # SACK len 3 + garbage
    ],
)
def test_malformed_tcp_options_ship_byte_exact(opts):
    seg = _hdr(5 + len(opts) // 4) + opts
    conn = _open()
    conn.send(seg)
    assert bytes(conn.sent[0])[20:] == seg


def test_zero_checksum_still_computed_and_valid():
    seg = _hdr(5, 0) + b"abc"
    conn = _open()
    conn.send(seg)
    wire = bytes(conn.sent[0])
    out = wire[20:]
    assert out[:16] == seg[:16] and out[18:] == seg[18:]
    assert out[16:18] != b"\x00\x00"
    # Valid per scapy's own recomputation over the whole packet.
    pkt = scapy_all.IP(wire)
    good = pkt[scapy_all.TCP].chksum
    del pkt[scapy_all.TCP].chksum
    assert scapy_all.IP(bytes(pkt))[scapy_all.TCP].chksum == good


def test_send_errors_are_boofuzz_exceptions():
    conn = _open()

    def boom(*a, **k):
        raise OSError(90, "Message too long")

    conn.scapy_send = boom
    with pytest.raises(bz.BoofuzzTargetConnectionAborted):
        conn.send(b"x" * 10)


def test_send_when_closed_is_boofuzz_exception():
    conn = ScapyRawConnection(host="10.0.0.2", port=80, source_ip="10.0.0.1")
    with pytest.raises(bz.BoofuzzTargetConnectionAborted):
        conn.send(b"x")


def test_ipv6_host_selects_ipv6_header():
    conn = ScapyRawConnection(host="2001:db8::1", port=80, source_ip="2001:db8::2")
    assert conn.ipv6
    conn.open()
    conn.sent = []
    conn.scapy_send = lambda pkt, *a, **k: conn.sent.append(pkt)
    seg = _hdr(5, 0)
    conn.send(seg)
    wire = bytes(conn.sent[0])
    assert wire[0] >> 4 == 6 and wire[6] == 6
    assert wire[40:56] == seg[:16]
    assert wire[56:58] != b"\x00\x00"
    pkt = scapy_all.IPv6(wire)
    good = pkt[scapy_all.TCP].chksum
    del pkt[scapy_all.TCP].chksum
    assert scapy_all.IPv6(bytes(pkt))[scapy_all.TCP].chksum == good
