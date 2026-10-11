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


class _BoomRawSock:
    """Raw socket whose sendto/recvfrom raise a chosen OSError."""

    def __init__(self, err=errno.ENETUNREACH):
        self.err = err

    def sendto(self, data, addr):
        raise OSError(self.err, "synthetic")

    def recvfrom(self, n):
        raise OSError(self.err, "synthetic")


class TestZ3RawSocketMapsToBoofuzz:
    """Z3: a transport error on the raw socket (dead target, ENETUNREACH)
    escaped as a builtin ConnectionError, which boofuzz's session does not
    catch, so the campaign aborted. It must map to a boofuzz connection
    exception, as udp.py does."""

    def _conn(self):
        from oida.fuzz.core.connections.raw_socket import RawSocketConnection

        c = RawSocketConnection("127.0.0.1", protocol="raw")
        c._sock = _BoomRawSock()
        return c

    def test_send_error_maps(self):
        with pytest.raises(bz.BoofuzzTargetConnectionAborted):
            self._conn().send(b"x")

    def test_recv_error_maps(self):
        with pytest.raises(bz.BoofuzzTargetConnectionAborted):
            self._conn().recv()

    def test_send_without_socket_maps(self):
        from oida.fuzz.core.connections.raw_socket import RawSocketConnection

        with pytest.raises(bz.BoofuzzTargetConnectionAborted):
            RawSocketConnection("127.0.0.1").send(b"x")


class _BoomSerial:
    is_open = True

    def write(self, data):
        import serial

        raise serial.SerialException("device disconnected")

    def read(self, n):
        import serial

        raise serial.SerialException("device disconnected")

    def flush(self):
        pass


class TestZ3SerialMapsToBoofuzz:
    """Z3: a SerialException (target unplugged / power-cycled) escaped as a
    builtin exception and aborted the campaign. Map it like udp.py."""

    def _conn(self):
        from oida.fuzz.core.connections.serial import SerialConnection

        c = SerialConnection("/dev/null")
        c._log = _FakeLog()
        c._serial = _BoomSerial()
        return c

    def test_send_error_maps(self):
        with pytest.raises(bz.BoofuzzTargetConnectionAborted):
            self._conn().send(b"x")

    def test_recv_error_maps(self):
        with pytest.raises(bz.BoofuzzTargetConnectionAborted):
            self._conn().recv()

    def test_send_without_port_maps(self):
        from oida.fuzz.core.connections.serial import SerialConnection

        c = SerialConnection("/dev/null")
        c._log = _FakeLog()
        c._serial = None
        with pytest.raises(bz.BoofuzzTargetConnectionAborted):
            c.send(b"x")


class TestZ4StatefulOpenPreservesHandshakeError:
    """Z4: when close() during the except also raises, reusing the name `e`
    deleted the outer handshake error and the log line raised
    UnboundLocalError. open() must surface the original handshake error."""

    def _conn(self):
        from oida.fuzz.core.connections.stateful import StatefulConnection

        class _C(StatefulConnection):
            def _perform_handshake(self):
                raise ConnectionError("handshake rejected")

        c = _C("127.0.0.1", 1, max_retries=1, retry_delay=0)
        c._log = _FakeLog()
        return c

    def test_open_raises_handshake_error_not_unboundlocal(self, monkeypatch):
        from boofuzz import TCPSocketConnection
        from oida.fuzz.core.connections.tcp import ResilientTCPConnection

        conn = self._conn()
        # open() reaches the socket via super()._open_socket/_connect_socket,
        # so stub those on the boofuzz base (an instance attr would be
        # bypassed) to get past TCP connect and into the handshake.
        monkeypatch.setattr(TCPSocketConnection, "_open_socket", lambda self: None)
        monkeypatch.setattr(TCPSocketConnection, "_connect_socket", lambda self: None)
        monkeypatch.setattr(
            ResilientTCPConnection,
            "close",
            lambda self: (_ for _ in ()).throw(OSError("close boom")),
        )
        with pytest.raises(Exception) as exc:
            conn.open()
        assert not isinstance(exc.value, UnboundLocalError)
        assert "handshake rejected" in str(exc.value)
