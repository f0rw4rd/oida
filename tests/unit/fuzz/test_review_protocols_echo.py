"""Regression tests for the echo fuzzer review findings."""

import socket
import threading

from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.protocols.echo import EchoFuzzer


def _udp_echo():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))

    def loop():
        while True:
            try:
                d, a = s.recvfrom(65535)
                s.sendto(d, a)
            except OSError:
                return

    threading.Thread(target=loop, daemon=True).start()
    return s


def _fuzzer(port, **opts):
    cfg = FuzzerConfig(
        target_ip="127.0.0.1", target_port=port, protocol="echo", protocol_options=opts
    )
    return EchoFuzzer(cfg)


def test_udp_mode_preflight_passes_on_udp_only_echo():
    srv = _udp_echo()
    try:
        f = _fuzzer(srv.getsockname()[1], use_udp=True)
        ok, msg = f._preflight_check()
        assert ok, msg
    finally:
        srv.close()


def test_udp_mode_detects_dead_udp_echo_despite_tcp_listener():
    tcp = socket.socket()
    tcp.bind(("127.0.0.1", 0))
    tcp.listen(5)
    try:
        f = _fuzzer(tcp.getsockname()[1], use_udp=True)  # TCP open, no UDP listener
        ok, _ = f._preflight_check()
        assert not ok
    finally:
        tcp.close()


def test_tcp_mode_keeps_default_monitors():
    f = _fuzzer(7)
    assert [type(m).__name__ for m in f.monitor.monitors] == ["SocketHealthMonitor"]
