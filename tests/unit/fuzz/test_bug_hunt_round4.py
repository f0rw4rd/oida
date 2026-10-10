"""Regression tests for the round-4 fuzzer review (CODE_REVIEW.md section 9).

Each class names the review item it pins.
"""

import errno

import pytest
from boofuzz import exception as bz

from tests.unit.fuzz.test_bug_hunt_round3 import _RaisingSock
from tests.unit.fuzz.test_reply_policy_wiring import _FakeLog


def _tcp_conn(resilient=False):
    from oida.fuzz.core.connections.tcp import ResilientTCPConnection

    conn = ResilientTCPConnection("127.0.0.1", 1, max_reconnect_attempts=1, reconnect_delay=0)
    conn._log = _FakeLog()
    conn.resilient = resilient
    return conn


class TestZ1DeadSocketRecvIsAReset:
    """Z1: once the target died and a reconnect failed, the socket is left
    unconnected and recv raises ENOTCONN. boofuzz maps only ECONNRESET /
    ENETRESET, so the raw OSError aborted fuzz_all() and no crash was
    recorded. It must surface as BoofuzzTargetConnectionReset."""

    @pytest.mark.parametrize("err", [errno.ENOTCONN, errno.EPIPE])
    def test_recv_maps_dead_socket_errno_to_reset(self, err):
        conn = _tcp_conn()
        conn._sock = _RaisingSock(err)
        with pytest.raises(bz.BoofuzzTargetConnectionReset):
            conn.recv(1024)

    @pytest.mark.parametrize("err", [errno.ENOTCONN, errno.EPIPE])
    def test_recv_no_wait_maps_dead_socket_errno_to_reset(self, err):
        conn = _tcp_conn()
        conn._sock = _RaisingSock(err)
        with pytest.raises(bz.BoofuzzTargetConnectionReset):
            conn._recv_no_wait(1024, poll_seconds=0.01)

    def test_resilient_recv_with_failed_reconnect_raises_reset(self, monkeypatch):
        conn = _tcp_conn(resilient=True)
        conn._sock = _RaisingSock(errno.ENOTCONN)
        monkeypatch.setattr(conn, "_reconnect", lambda **kw: False)
        with pytest.raises(bz.BoofuzzTargetConnectionReset):
            conn.recv(1024)
        assert conn.last_recv_was_reset is True
