"""Regression tests for NTP fuzzer review findings (monitors, MAC size, mode-7 header)."""

import socket
import struct
import threading

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS


def _fuzzer(auth=False, port=123):
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=port,
        protocol_type=ProtocolType.UDP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    config.protocol_options = {"enable_auth": auth}
    return PROTOCOL_FUZZERS["ntp"](config=config, connection_factory=MockConnectionFactory())


def _nodes(fz):
    return {n.name: n for n in fz.session.nodes.values() if hasattr(n, "render")}


def _udp_probe_monitor(port, timeout=2):
    """Return the monitor from setup_custom_monitors that is not a ping monitor."""
    fz = _fuzzer(port=port)
    monitors = [m for m in fz.setup_custom_monitors() if type(m).__name__ != "PingMonitor"]
    assert monitors, "no protocol-level (UDP/123) monitor configured"
    mon = monitors[0]
    mon.timeout = timeout
    return mon


def test_udp_probe_alive_when_server_answers_and_failed_when_closed():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    srv.settimeout(3)
    port = srv.getsockname()[1]
    seen = []

    def serve():
        data, addr = srv.recvfrom(2048)
        seen.append(data)
        srv.sendto(b"\x24" + b"\x00" * 47, addr)

    t = threading.Thread(target=serve)
    t.start()
    assert _udp_probe_monitor(port)._check_alive_once() is True
    t.join()
    srv.close()
    assert len(seen[0]) == 48 and seen[0][0] & 7 == 3

    # port now closed: ICMP unreachable must be reported as a failed probe
    assert _udp_probe_monitor(port, timeout=1)._check_alive_once() is False


def test_auth_request_mac_is_16_bytes():
    data = _nodes(_fuzzer(auth=True))["NTP_Auth_Request"].render()
    assert len(data) == 48 + 4 + 16


@pytest.mark.parametrize("name", ["NTP_Private_Request", "NTP_Monlist_Attack"])
def test_mode7_header_is_8_bytes_with_spec_fields(name):
    data = _nodes(_fuzzer())[name].render()
    assert len(data) == 8
    assert data[0] & 7 == 7
    assert struct.unpack(">HH", data[4:8]) == (0, 0)
