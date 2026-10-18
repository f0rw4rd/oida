"""Round-2 regression tests for the DHCPv6 fuzzer monitor and reply policy."""

import socket
import threading

import pytest

from oida.fuzz.protocols.dhcp import DHCPFuzzer, DHCPv6Fuzzer, DHCPv6SolicitMonitor


def _v6_server(family, addr, reply_type=7):
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.bind((addr, 0))
    s.settimeout(3)
    seen = []

    def run():
        try:
            data, peer = s.recvfrom(4096)
        except OSError:
            return
        seen.append(data[0])
        s.sendto(bytes([reply_type]) + data[1:4], peer)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return s, seen, t


@pytest.mark.parametrize("family,addr", [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")])
def test_monitor_sees_dhcpv6_server_alive(family, addr):
    try:
        srv, seen, t = _v6_server(family, addr)
    except OSError:
        pytest.skip("address family unavailable")
    mon = DHCPv6SolicitMonitor(addr, srv.getsockname()[1], timeout=2)
    try:
        assert mon._check_alive_once() is True
    finally:
        t.join(3)
        srv.close()
    assert seen and seen[0] in (11, 12)


def test_monitor_dead_when_no_reply():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    try:
        mon = DHCPv6SolicitMonitor("127.0.0.1", s.getsockname()[1], timeout=1)
        assert mon._check_alive_once() is False
    finally:
        s.close()


def test_dhcpv6_fuzzer_uses_v6_monitor_and_reply_policy():
    assert DHCPv6Fuzzer.reply_policy(b"\x01") is False
    assert DHCPFuzzer.reply_policy(b"\x01") is False
    f = DHCPv6Fuzzer.__new__(DHCPv6Fuzzer)

    class C:
        target_ip = "::1"
        target_port = 547

    f.config = C()
    mons = f.setup_custom_monitors()
    assert len(mons) == 1 and isinstance(mons[0], DHCPv6SolicitMonitor)
    assert DHCPv6Fuzzer.DEFAULT_MONITORS != "dhcp:50"
