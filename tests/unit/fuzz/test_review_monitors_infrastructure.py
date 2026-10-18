"""Regression tests for monitors/infrastructure.py review findings."""

from unittest.mock import patch

from oida.fuzz.monitors import infrastructure
from oida.fuzz.monitors.infrastructure import DHCPDiscoverMonitor


class _FakeUdp:
    """Kernel boundary: a server replies to client port 68 (RFC 2131 4.1)."""

    last = None
    privileged = True

    def __init__(self, *a, **kw):
        self.bound = None
        self.sent = None
        _FakeUdp.last = self

    def settimeout(self, t):
        pass

    def setsockopt(self, *a):
        pass

    def bind(self, addr):
        if addr[1] == 68 and not _FakeUdp.privileged:
            raise PermissionError("port 68")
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
        if self.bound and self.bound[1] == 68:
            return bytes([2]) + self.sent[1:240] + b"\x35\x01\x02\xff", ("10.0.0.1", 67)
        raise TimeoutError("reply went to port 68, nobody listening")

    def close(self):
        pass


def _probe():
    m = DHCPDiscoverMonitor("10.0.0.1", 67, timeout=1)
    with patch.object(infrastructure.socket, "socket", _FakeUdp):
        return m._check_alive_once()


def test_offer_sent_to_port_68_is_received():
    _FakeUdp.privileged = True
    assert _probe() is True
    assert _FakeUdp.last.bound[1] == 68


def test_unprivileged_is_inconclusive_not_down():
    _FakeUdp.privileged = False
    try:
        assert _probe() is True  # cannot judge; never declare a healthy server dead
    finally:
        _FakeUdp.privileged = True
