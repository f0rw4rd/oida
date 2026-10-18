"""Round-2 regressions for monitors/infrastructure.py."""

import socket
import struct
from unittest.mock import patch

from oida.fuzz.monitors import infrastructure
from oida.fuzz.monitors.infrastructure import DHCPDiscoverMonitor


class _Udp:
    privileged = True
    last = None

    def __init__(self, family=None, kind=None):
        self.family = family
        self.bound = None
        self.sent = None
        _Udp.last = self

    def settimeout(self, t):
        pass

    def setsockopt(self, *a):
        pass

    def bind(self, addr):
        if not _Udp.privileged:
            raise PermissionError("client port")
        self.bound = addr

    def sendto(self, data, addr):
        self.sent = data

    def connect(self, addr):
        self.peer = addr

    def send(self, data):
        self.sent = data

    def recv(self, n):
        return self.recvfrom(n)[0]

    def recvfrom(self, n):
        if self.sent[0] == 1 and len(self.sent) < 100:  # DHCPv6 SOLICIT
            return bytes([2]) + self.sent[1:4] + b"\x00\x01\x00\x00", ("::1", 547)
        return bytes([2]) + self.sent[1:240] + b"\xff", ("10.0.0.1", 67)

    def close(self):
        pass


def _probe(host, port):
    m = DHCPDiscoverMonitor(host, port, timeout=1)
    with patch.object(infrastructure.socket, "socket", _Udp):
        return m._check_alive_once(), m


def test_bind_failure_is_not_target_down():
    _Udp.privileged = False
    try:
        for host, port in (("10.0.0.1", 67), ("::1", 547)):
            ok, m = _probe(host, port)
            assert ok is True
            assert not m.baseline_established
    finally:
        _Udp.privileged = True


def test_dhcpv6_target_uses_solicit_over_ipv6():
    ok, m = _probe("::1", 547)
    assert ok is True and m.baseline_established
    s = _Udp.last
    assert s.family == socket.AF_INET6
    assert s.bound[1] == 546
    assert s.sent[0] == 1  # SOLICIT
    assert struct.unpack(">H", s.sent[4:6])[0] == 1  # Client Identifier option


def test_dhcpv6_port_over_ipv4_still_solicit():
    ok, _ = _probe("10.0.0.1", 547)
    assert ok is True
    assert _Udp.last.family == socket.AF_INET and _Udp.last.sent[0] == 1
