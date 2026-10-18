"""Regression tests for review findings in the NetBIOS (NBNS) fuzzer."""

import socket
import struct
import threading

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols.netbios import NetBIOSFuzzer

pytestmark = pytest.mark.core


def _fuzzer(port=137):
    config = FuzzerConfig(
        target_ip="127.0.0.1", target_port=port, protocol_type=ProtocolType.UDP, enumerate=False
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    return NetBIOSFuzzer(config=config, connection_factory=MockConnectionFactory())


def _walk_label(pkt: bytes) -> int:
    """Offset just past the owner name; -1 if the walk ends outside the packet."""
    off = 12
    while True:
        if off >= len(pkt):
            return -1
        n = pkt[off]
        off += 1 + n
        if n == 0:
            return off
        if off > len(pkt):
            return -1


def test_unterminated_name_is_not_terminated_by_qtype_high_byte():
    fuzzer = _fuzzer()
    node = next(n for n in fuzzer.session.nodes.values() if n.name == "NetBIOS_Name_Unterminated")
    pkt = node.render()
    # A decoder honouring the null terminator must never find one: the walk
    # runs off the end of the packet.
    assert _walk_label(pkt) == -1


def test_default_monitor_probes_the_nbns_data_plane():
    monitors = _fuzzer().monitor.monitors
    names = [type(m).__name__ for m in monitors]
    assert names == ["NBSTATQueryMonitor"]


def _serve_once(sock, reply=True):
    data, addr = sock.recvfrom(512)
    if reply:
        # Response: txid echoed, QR bit set
        sock.sendto(data[:2] + b"\x84\x00" + data[4:], addr)
    return data


def test_nbstat_monitor_detects_dead_daemon_on_live_host():
    from oida.fuzz.protocols.netbios import NBSTATQueryMonitor

    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    t = threading.Thread(target=_serve_once, args=(srv,))
    t.start()
    mon = NBSTATQueryMonitor("127.0.0.1", port, timeout=1.0)
    assert mon._check_alive_once() is True
    t.join()
    srv.close()
    # Host is up but nothing listens on the port now: ICMP port-unreachable.
    assert mon._check_alive_once() is False
    assert mon._probe_verdict == "dead"


def test_nbstat_monitor_probe_is_wellformed_nbstat_query():
    from oida.fuzz.protocols.netbios import NBSTATQueryMonitor

    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    srv.settimeout(2)
    got = []
    t = threading.Thread(target=lambda: got.append(_serve_once(srv)))
    t.start()
    NBSTATQueryMonitor("127.0.0.1", srv.getsockname()[1], timeout=1.0)._check_alive_once()
    t.join()
    srv.close()
    pkt = got[0]
    assert struct.unpack(">HHHHH", pkt[2:12]) == (0, 1, 0, 0, 0)
    assert pkt[12:46] == b"\x20CK" + b"A" * 30 + b"\x00"
    assert pkt[46:] == b"\x00\x21\x00\x01"
