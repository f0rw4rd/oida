"""Regression tests for HART-IP fuzzer review findings."""

import socket
import threading

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols.hart_ip import HARTIPFuzzer, HARTIPSessionMonitor

pytestmark = pytest.mark.core


def _build(**overrides):
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=5094,
        protocol_type=ProtocolType.UDP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    for key, value in overrides.items():
        setattr(config, key, value)
    return HARTIPFuzzer(config=config, connection_factory=MockConnectionFactory())


def _udp_server(reply):
    """Loopback UDP server answering every datagram with `reply` (None = silent)."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    srv.settimeout(0.2)
    stop = threading.Event()
    seen = []

    def loop():
        while not stop.is_set():
            try:
                data, addr = srv.recvfrom(2048)
            except OSError:
                continue
            seen.append(data)
            if reply is not None:
                srv.sendto(reply, addr)

    t = threading.Thread(target=loop, daemon=True)
    t.start()

    def close():
        stop.set()
        t.join()
        srv.close()

    return srv.getsockname()[1], seen, close


def test_default_monitor_is_protocol_level_not_icmp():
    """A hipserver crash leaves ICMP up, so the effective monitor must speak HART-IP."""
    monitors = _build().setup_custom_monitors()
    assert len(monitors) == 1
    assert isinstance(monitors[0], HARTIPSessionMonitor)


def test_session_monitor_alive_on_response():
    resp = b"\x01\x01\x00\x00\x00\x01\x00\x0d\x00\x00\x00\x00\x00"
    port, seen, close = _udp_server(resp)
    try:
        mon = HARTIPSessionMonitor("127.0.0.1", port, timeout=1.0)
        assert mon._check_alive_once() is True
    finally:
        close()
    assert seen and seen[0][:2] == b"\x01\x00"  # a Session-Initiate request


def test_session_monitor_dead_when_process_silent():
    """Host up (socket bound) but no HART-IP answer: not alive."""
    port, _, close = _udp_server(None)
    try:
        mon = HARTIPSessionMonitor("127.0.0.1", port, timeout=0.3)
        assert mon._check_alive_once() is False
    finally:
        close()


def test_session_monitor_rejects_non_hartip_reply():
    port, _, close = _udp_server(b"junk")
    try:
        mon = HARTIPSessionMonitor("127.0.0.1", port, timeout=0.5)
        assert mon._check_alive_once() is False
    finally:
        close()


def _mutation_rows(name):
    fuzzer = _build(enabled_requests=[name])
    req = next(n for n in fuzzer.session.nodes.values() if n.name == name)
    rows = []
    for muts in req.get_mutations():
        rows.append((tuple(m.qualified_name for m in muts), req.render()))
    return rows


def test_version_boundary_other_fields_mutate_under_valid_version():
    rows = _mutation_rows("HARTIP_Version_Boundary")
    other = [r for names, r in rows if not any(n.endswith("version") for n in names)]
    assert other
    assert all(r[0] == 0x01 for r in other)


def test_bytecount_lie_other_fields_mutate_under_matching_bytecount():
    rows = _mutation_rows("HARTIP_ByteCount_Lie")
    other = [r for names, r in rows if not any(n.endswith("byte_count") for n in names)]
    assert other
    assert all(r[6:8] == b"\x00\x0d" for r in other)
