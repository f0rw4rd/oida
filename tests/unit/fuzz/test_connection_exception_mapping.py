"""Connection failures must surface as boofuzz exceptions, never builtins.

boofuzz's session loop catches ONLY ``BoofuzzTargetConnection*``: per-case
send/recv handle Reset/Aborted/SSLError and per-case open() handles
FailedError. Any other exception (OSError, ConnectionError, BlockingIOError,
bare Exception, ssl.SSLError) aborts the whole campaign. These tests drive the
real connection methods with a fake socket (the only mocked boundary) raising
the relevant errno and assert the escaping type.
"""

import errno
import socket
import ssl

import pytest
from boofuzz import exception as bz

from oida.fuzz.core.connections import errors
from tests.unit.fuzz.test_reply_policy_wiring import _FakeLog

ABORT_ERRNOS = [errno.EHOSTUNREACH, errno.EPERM, errno.EBADF, errno.ENETUNREACH, errno.EMSGSIZE]
RESET_ERRNOS = [errno.ECONNRESET, errno.EPIPE]


def _oserr(code):
    return OSError(code, "synthetic")


class FakeSock:
    """Socket stand-in; each op raises the configured exception if set."""

    def __init__(self, send=None, recv=None, connect=None, recv_data=b""):
        self._send, self._recv, self._connect = send, recv, connect
        self._recv_data = recv_data

    def setsockopt(self, *a, **k):
        pass

    def settimeout(self, t):
        pass

    def gettimeout(self):
        return 1.0

    def setblocking(self, *a):
        pass

    def connect(self, addr):
        if self._connect:
            raise self._connect

    def sendall(self, data):
        if self._send:
            raise self._send

    def send(self, data):
        if self._send:
            raise self._send
        return len(data)

    def recv(self, n):
        if self._recv:
            raise self._recv
        return self._recv_data

    def sendto(self, data, addr):
        return self.send(data)

    def recvfrom(self, n):
        return self.recv(n), ("127.0.0.1", 1)

    def close(self):
        pass


def _patch_socket(monkeypatch, sock):
    monkeypatch.setattr(socket, "socket", lambda *a, **k: sock)


def _tcp(sock=None):
    from oida.fuzz.core.connections.tcp import ResilientTCPConnection

    conn = ResilientTCPConnection("127.0.0.1", 1)
    conn._log = _FakeLog()
    conn._sock = sock
    return conn


def _udp(sock=None):
    from oida.fuzz.core.connections.udp import CountingUDPConnection

    conn = CountingUDPConnection("127.0.0.1", 1, bind=("0.0.0.0", 0))
    conn._log = _FakeLog()
    conn._sock = sock
    return conn


class TestMapper:
    @pytest.mark.parametrize("code", RESET_ERRNOS + [errno.ECONNABORTED, errno.ENETRESET])
    def test_reset_family(self, code):
        assert isinstance(errors.map_io_error(_oserr(code)), bz.BoofuzzTargetConnectionReset)

    @pytest.mark.parametrize("code", ABORT_ERRNOS + [errno.ENOBUFS, errno.EACCES, None])
    def test_everything_else_is_aborted(self, code):
        exc = errors.map_io_error(_oserr(code))
        assert isinstance(exc, bz.BoofuzzTargetConnectionAborted)
        assert exc.socket_errno == code

    def test_open_failed(self):
        assert isinstance(
            errors.open_failed(_oserr(errno.EHOSTUNREACH)), bz.BoofuzzTargetConnectionFailedError
        )


@pytest.mark.parametrize("make", [_tcp, _udp], ids=["tcp", "udp"])
class TestSendRecvMapping:
    @pytest.mark.parametrize("code", ABORT_ERRNOS)
    def test_send_aborted(self, make, code):
        conn = make(FakeSock(send=_oserr(code)))
        with pytest.raises(bz.BoofuzzTargetConnectionAborted):
            conn.send(b"abc")

    @pytest.mark.parametrize("code", RESET_ERRNOS)
    def test_send_reset(self, make, code):
        conn = make(FakeSock(send=_oserr(code)))
        with pytest.raises(bz.BoofuzzTargetConnectionReset):
            conn.send(b"abc")

    @pytest.mark.parametrize("code", ABORT_ERRNOS)
    def test_recv_aborted(self, make, code):
        conn = make(FakeSock(recv=_oserr(code)))
        with pytest.raises(bz.BoofuzzTargetConnectionAborted):
            conn.recv(64)

    @pytest.mark.parametrize("code", RESET_ERRNOS)
    def test_recv_reset(self, make, code):
        conn = make(FakeSock(recv=_oserr(code)))
        with pytest.raises(bz.BoofuzzTargetConnectionReset):
            conn.recv(64)

    @pytest.mark.parametrize("code", ABORT_ERRNOS)
    def test_recv_no_wait_aborted(self, make, code):
        conn = make(FakeSock(recv=_oserr(code)))
        with pytest.raises(bz.BoofuzzTargetConnectionAborted):
            conn._recv_no_wait(64, poll_seconds=0.01)

    @pytest.mark.parametrize("code", RESET_ERRNOS)
    def test_recv_no_wait_reset(self, make, code):
        conn = make(FakeSock(recv=_oserr(code)))
        with pytest.raises(bz.BoofuzzTargetConnectionReset):
            conn._recv_no_wait(64, poll_seconds=0.01)

    def test_timeout_still_silence(self, make):
        conn = make(FakeSock(recv=socket.timeout("t")))
        assert conn._recv_no_wait(64, poll_seconds=0.01) == b""


class TestTcpOpen:
    @pytest.mark.parametrize("code", [errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EACCES])
    def test_open_unmapped_errno_is_failed_error(self, monkeypatch, code):
        _patch_socket(monkeypatch, FakeSock(connect=_oserr(code)))
        conn = _tcp()
        with pytest.raises(bz.BoofuzzTargetConnectionFailedError):
            conn.open()

    def test_refused_stays_failed_error(self, monkeypatch):
        _patch_socket(monkeypatch, FakeSock(connect=_oserr(errno.ECONNREFUSED)))
        with pytest.raises(bz.BoofuzzTargetConnectionFailedError):
            _tcp().open()


class TestEagainPersist:
    def _conn(self):
        conn = _tcp(FakeSock())
        conn.resilient = True
        conn.max_reconnect_attempts = 0  # reconnect() fails immediately
        return conn

    def test_send_eagain_persist_aborted(self, monkeypatch):
        monkeypatch.setattr("time.sleep", lambda s: None)
        conn = self._conn()
        conn._sock = FakeSock(send=BlockingIOError(errno.EAGAIN, "again"))
        with pytest.raises(bz.BoofuzzTargetConnectionAborted):
            conn.send(b"abc")


class TestIEC104Open:
    def _conn(self):
        from oida.fuzz.core.connections.tcp import IEC104SocketConnection

        conn = IEC104SocketConnection("127.0.0.1", 2404, max_retries=0, retry_delay=0)
        conn._log = _FakeLog()
        return conn

    def test_silent_peer_timeout_is_failed_error(self, monkeypatch):
        _patch_socket(monkeypatch, FakeSock(recv=socket.timeout("silent")))
        with pytest.raises(bz.BoofuzzTargetConnectionFailedError):
            self._conn().open()

    def test_closed_peer_is_failed_error(self, monkeypatch):
        _patch_socket(monkeypatch, FakeSock(recv_data=b""))
        with pytest.raises(bz.BoofuzzTargetConnectionFailedError):
            self._conn().open()

    def test_rst_is_failed_error(self, monkeypatch):
        _patch_socket(monkeypatch, FakeSock(recv=ConnectionResetError(errno.ECONNRESET, "rst")))
        with pytest.raises(bz.BoofuzzTargetConnectionFailedError):
            self._conn().open()

    def test_bad_start_byte_is_failed_error(self, monkeypatch):
        _patch_socket(monkeypatch, FakeSock(recv_data=b"\x00"))
        with pytest.raises(bz.BoofuzzTargetConnectionFailedError):
            self._conn().open()


class TestStatefulOpen:
    def _conn(self):
        from oida.fuzz.core.connections.stateful import StatefulConnection

        class _Banner(StatefulConnection):
            def _perform_handshake(self):
                self._consume_banner(expected_prefix=b"220")

        conn = _Banner("127.0.0.1", 21, protocol_name="FTP", max_retries=0, retry_delay=0)
        conn._log = _FakeLog()
        return conn

    def test_wrong_banner_is_failed_error(self, monkeypatch):
        _patch_socket(monkeypatch, FakeSock(recv_data=b"500 nope"))
        with pytest.raises(bz.BoofuzzTargetConnectionFailedError):
            self._conn().open()

    def test_connect_error_is_failed_error(self, monkeypatch):
        _patch_socket(monkeypatch, FakeSock(connect=_oserr(errno.EHOSTUNREACH)))
        with pytest.raises(bz.BoofuzzTargetConnectionFailedError):
            self._conn().open()


class TestSSLOpen:
    def _conn(self):
        from oida.fuzz.core.connections.tcp import SafeSSLSocketConnection

        return SafeSSLSocketConnection("127.0.0.1", 443, sslcontext=ssl.create_default_context())

    def test_connect_error_is_failed_error(self, monkeypatch):
        _patch_socket(monkeypatch, FakeSock(connect=_oserr(errno.EHOSTUNREACH)))
        monkeypatch.setattr(
            ssl.SSLContext, "wrap_socket", lambda self, sock, **k: sock, raising=True
        )
        with pytest.raises(bz.BoofuzzTargetConnectionFailedError):
            self._conn().open()

    def test_handshake_reset_is_failed_error(self, monkeypatch):
        _patch_socket(monkeypatch, FakeSock())

        def _reset(self, sock, **k):
            raise ConnectionResetError(errno.ECONNRESET, "rst")

        monkeypatch.setattr(ssl.SSLContext, "wrap_socket", _reset, raising=True)
        with pytest.raises(bz.BoofuzzTargetConnectionFailedError):
            self._conn().open()

    def test_factory_returns_safe_ssl(self):
        from oida.fuzz.core.connections.tcp import RealConnectionFactory, SafeSSLSocketConnection

        conn = RealConnectionFactory().create_connection("127.0.0.1", 443, "ssl")
        assert isinstance(conn, SafeSSLSocketConnection)


class TestScapySend:
    def test_send_failure_is_aborted(self):
        pytest.importorskip("scapy")
        from oida.fuzz.core.connections.scapy import ScapyRawConnection

        conn = ScapyRawConnection("127.0.0.1", source_ip="127.0.0.1")
        conn._log = _FakeLog()
        conn.open()

        def _boom(packet, verbose=False):
            raise PermissionError(errno.EPERM, "no raw sockets")

        conn.scapy_send = _boom  # the scapy send boundary
        with pytest.raises(bz.BoofuzzTargetConnectionAborted):
            conn.send(b"\x00" * 20)

    def test_send_when_not_open_is_aborted(self):
        from oida.fuzz.core.connections.scapy import ScapyRawConnection

        conn = ScapyRawConnection("127.0.0.1")
        with pytest.raises(bz.BoofuzzTargetConnectionAborted):
            conn.send(b"x")
