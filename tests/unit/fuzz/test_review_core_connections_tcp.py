"""Regression tests for the tcp.py connection review findings."""

import errno
import socket
import threading

import pytest
from boofuzz import exception as bz

from oida.fuzz.core.connections.tcp import IEC104SocketConnection, ResilientTCPConnection


class _RaisingSock:
    def __init__(self, exc):
        self.exc = exc

    def recv(self, n):
        raise self.exc

    def gettimeout(self):
        return 1.0

    def settimeout(self, t):
        pass


def _conn(resilient=True):
    conn = ResilientTCPConnection("127.0.0.1", 1, max_reconnect_attempts=1, reconnect_delay=0)
    conn.resilient = resilient
    conn.reconnects = 0

    def fake_reconnect(**kw):
        conn.reconnects += 1
        return True

    conn._reconnect = fake_reconnect
    return conn


class TestResilientResetNotSwallowed:
    """-R mode must reconnect but still surface a peer RST to the session."""

    def test_recv_reset_reconnects_and_raises(self):
        conn = _conn()
        conn._sock = _RaisingSock(OSError(errno.ECONNRESET, "reset"))
        with pytest.raises(bz.BoofuzzTargetConnectionReset):
            conn.recv(1024)
        assert conn.reconnects == 1
        assert conn.reset_count == 1

    def test_boofuzz_reset_exception_reconnects_and_raises(self, monkeypatch):
        conn = _conn()

        def boom(self, n):
            raise bz.BoofuzzTargetConnectionReset()

        monkeypatch.setattr("boofuzz.TCPSocketConnection.recv", boom)
        with pytest.raises(bz.BoofuzzTargetConnectionReset):
            conn.recv(1024)
        assert conn.reconnects == 1

    def test_no_wait_recv_reset_reconnects_and_raises(self):
        conn = _conn()
        conn._sock = _RaisingSock(OSError(errno.ECONNRESET, "reset"))
        with pytest.raises(bz.BoofuzzTargetConnectionReset):
            conn._recv_no_wait(1024, poll_seconds=0.01)
        assert conn.reconnects == 1


class _EagainSock:
    def send(self, data):
        raise BlockingIOError(errno.EAGAIN, "again")

    def gettimeout(self):
        return 1.0

    def settimeout(self, t):
        pass


class TestEagainSendDoesNotReconnectWhenNotResilient:
    def _prep(self, monkeypatch, resilient):
        monkeypatch.setattr("oida.fuzz.core.connections.tcp.time.sleep", lambda s: None)
        conn = _conn(resilient=resilient)
        conn._sock = _EagainSock()
        return conn

    def test_non_resilient_raises_without_reconnect(self, monkeypatch):
        conn = self._prep(monkeypatch, False)
        with pytest.raises(bz.BoofuzzTargetConnectionReset):
            conn.send(b"x" * 100)
        assert conn.reconnects == 0

    def test_resilient_still_reconnects(self, monkeypatch):
        conn = self._prep(monkeypatch, True)
        # Reconnect happened; the retried send still stalls, surfaced typed
        # (boofuzz-mapped) with the original BlockingIOError as the cause.
        with pytest.raises(bz.BoofuzzTargetConnectionAborted) as ei:
            conn.send(b"x" * 100)
        assert isinstance(ei.value.__cause__, BlockingIOError)
        assert conn.reconnects == 1


class TestIEC104HandshakeFailureIsTyped:
    def test_closing_peer_raises_boofuzz_connection_failed(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        port = srv.getsockname()[1]

        def acc():
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                c.close()

        threading.Thread(target=acc, daemon=True).start()
        try:
            conn = IEC104SocketConnection(
                "127.0.0.1", port, timeout=1, max_reconnect_attempts=0, reconnect_delay=0
            )
            with pytest.raises(bz.BoofuzzTargetConnectionFailedError):
                conn.open()
        finally:
            srv.close()
