"""Regression tests for the round-4 fuzzer review (CODE_REVIEW.md section 9).

Each class names the review item it pins.
"""

import contextlib
import errno
import socket
import threading
import time
from types import SimpleNamespace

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


class TestZ5CrashContextCoversMonitorLag:
    """Z5: the crash-context buffer was sized from config.monitor_check_interval
    alone, but a -M spec such as "socket:1000" raises the CombinedMonitor
    interval to 1000. A crash detected 1000 cases late fell outside the 200-case
    window and the culprit case was never persisted. The buffer must cover the
    largest monitor interval in effect."""

    def _manager(self, monitor):
        from oida.fuzz.core.database.mock import MockDatabase
        from oida.fuzz.core.session.manager import TestCaseManager

        config = SimpleNamespace(
            session_filename="unused",
            monitor_check_interval=100,
            protocol="modbus",
            seed=None,
            options={},
            target_ip="127.0.0.1",
            target_port=502,
        )
        fuzzer = SimpleNamespace(config=config, log=_FakeLog(), session=None, monitor=monitor)
        return TestCaseManager(fuzzer, database=MockDatabase())

    def test_buffer_covers_combined_monitor_interval(self):
        mgr = self._manager(SimpleNamespace(check_interval=1000, monitors=[]))
        assert mgr._buffer.maxsize >= 1000

    def test_buffer_covers_child_monitor_interval(self):
        child = SimpleNamespace(check_interval=700)
        mgr = self._manager(SimpleNamespace(check_interval=3, monitors=[child]))
        assert mgr._buffer.maxsize >= 700


def _wait_until_quiet(got, quiet=0.6, deadline=5.0):
    """Let the accept thread drain connections still queued in the backlog.

    session.fuzz() returns as soon as the last send leaves; closing the
    listener right then drops connections the server thread has not
    accepted yet (seen under -n 8 load as an empty ``got``).
    """
    end = time.monotonic() + deadline
    seen, last_change = len(got), time.monotonic()
    while time.monotonic() < end:
        time.sleep(0.05)
        if len(got) != seen:
            seen, last_change = len(got), time.monotonic()
        elif got and time.monotonic() - last_change >= quiet:
            return


class TestZ6AuthFailureStopsTheSend:
    """Z6: AuthenticationFailedError raised from the state-aware pre_send
    callback was caught by boofuzz (CallbackMonitor.pre_send and
    Session._pre_send both catch Exception) and the auth-requiring request
    was transmitted anyway. After an auth failure no such request may reach
    the target, while PRE_AUTH requests keep running."""

    def test_auth_requiring_request_not_sent_after_auth_failure(self):

        from boofuzz import Group, Request, Session, Static, Target, TCPSocketConnection

        from oida.fuzz.core.base_fuzzer import CommonState, RequestInfo
        from tests.unit.fuzz.test_stateful_fuzzer_fixes import _make_fuzzer

        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(50)
        port = srv.getsockname()[1]
        got = []

        def serve():
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                c.settimeout(0.3)
                try:
                    data = c.recv(100)
                    if data:
                        got.append(data)
                except OSError:
                    pass
                c.close()

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        session = None
        try:
            session = Session(
                target=Target(connection=TCPSocketConnection("127.0.0.1", port, recv_timeout=0.2)),
                web_port=None,
                fuzz_loggers=[],
                db_filename=":memory:",
                receive_data_after_fuzz=False,
                check_data_received_each_request=False,
            )
            # Object API, not s_initialize: keeps boofuzz's global REQUESTS
            # registry untouched.
            session.connect(
                Request(
                    "z6_auth_req",
                    children=(Static(default_value=b"AUTHREQ"), Group(values=[b"1", b"2"])),
                )
            )
            session.connect(
                Request(
                    "z6_pre_req",
                    children=(Static(default_value=b"PREAUTH"), Group(values=[b"1", b"2"])),
                )
            )

            fuzzer = _make_fuzzer(default_state=CommonState.AUTHENTICATED, auth_failed=True)
            fuzzer._available_requests = {
                "z6_auth_req": RequestInfo(
                    "z6_auth_req", "", requires_state=CommonState.AUTHENTICATED
                ),
                "z6_pre_req": RequestInfo("z6_pre_req", "", requires_state=CommonState.PRE_AUTH),
            }
            fuzzer._session = session
            fuzzer._setup_auth_callback()
            session.fuzz(max_depth=1)
            _wait_until_quiet(got)
        finally:
            if session is not None:
                session._db_logger._database_connection.close()
            srv.close()
            t.join(timeout=2)

        assert not any(d.startswith(b"AUTHREQ") for d in got), got
        assert any(d.startswith(b"PREAUTH") for d in got), got


@contextlib.contextmanager
def _tcp_server(handler):
    """Serve each accepted connection with ``handler(conn)`` on a thread."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)

    def run():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                handler(c)
            except OSError:
                pass
            finally:
                c.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    try:
        yield srv.getsockname()[1]
    finally:
        srv.close()
        t.join(timeout=2)


def _echo(c):
    c.settimeout(2)
    c.sendall(c.recv(256))


_COTP_CC = b"\x03\x00\x00\x0b\x06\xd0" + b"\x00" * 5
_COTP_DR = b"\x03\x00\x00\x0b\x06\x80\x00\x00\x00\x00\x00"
# TPKT + COTP DT + MMS confirmed-ResponsePDU / initiate-ResponsePDU
_MMS_CONFIRMED_RESP = b"\x03\x00\x00\x0e\x02\xf0\x80\xa1\x05\x02\x01\x01\xa2\x00"
_MMS_INITIATE_RESP = b"\x03\x00\x00\x0c\x02\xf0\x80\xa9\x03\x80\x01\x05"


def _mms_server(identify_reply, initiate_reply=_MMS_INITIATE_RESP):
    def handler(c):
        c.settimeout(2)
        c.recv(256)
        c.sendall(_COTP_CC)
        c.recv(512)
        c.sendall(initiate_reply)
        while c.recv(512):
            c.sendall(identify_reply)

    return handler


class TestZ8ProbeReplyIsValidated:
    """Z8: Modbus TCP, Modbus RTU-over-TCP and MMS monitors accepted any
    long-enough reply as proof of life: a reflector echoing the probe, or an
    MMS peer answering with a COTP Disconnect Request, kept a dead service
    scored alive."""

    def test_modbus_rejects_probe_echo(self):
        from oida.fuzz.monitors.industrial import ModbusMonitor

        with _tcp_server(_echo) as port:
            assert ModbusMonitor("127.0.0.1", port, timeout=1)._check_alive_once(None) is False

    def test_modbus_accepts_real_reply(self):
        from oida.fuzz.monitors.industrial import ModbusMonitor

        def reply(c):
            c.settimeout(2)
            c.recv(256)
            c.sendall(b"\x00\x01\x00\x00\x00\x05\x01\x03\x02\x00\x2a")

        with _tcp_server(reply) as port:
            assert ModbusMonitor("127.0.0.1", port, timeout=1)._check_alive_once(None) is True

    def test_modbus_rejects_wrong_transaction_id(self):
        from oida.fuzz.monitors.industrial import ModbusMonitor

        def reply(c):
            c.settimeout(2)
            c.recv(256)
            c.sendall(b"\x00\x07\x00\x00\x00\x05\x01\x03\x02\x00\x2a")

        with _tcp_server(reply) as port:
            assert ModbusMonitor("127.0.0.1", port, timeout=1)._check_alive_once(None) is False

    def test_modbus_rtu_rejects_probe_echo(self):
        from oida.fuzz.monitors.industrial import ModbusRTUMonitor

        with _tcp_server(_echo) as port:
            m = ModbusRTUMonitor(
                "127.0.0.1", slave_address=1, transport="tcp", tcp_port=port, timeout=1
            )
            assert m._check_alive_once(None) is False

    def test_modbus_rtu_accepts_real_reply(self):
        from oida.fuzz.monitors.industrial import ModbusRTUMonitor

        frame = b"\x01\x03\x02\x00\x2a"
        frame += ModbusRTUMonitor._calculate_crc(frame)

        def reply(c):
            c.settimeout(2)
            c.recv(256)
            c.sendall(frame)

        with _tcp_server(reply) as port:
            m = ModbusRTUMonitor(
                "127.0.0.1", slave_address=1, transport="tcp", tcp_port=port, timeout=1
            )
            assert m._check_alive_once(None) is True

    def test_mms_rejects_cotp_dr(self):
        from oida.fuzz.monitors.industrial import MMSMonitor

        with _tcp_server(_mms_server(_COTP_DR, initiate_reply=_COTP_DR)) as port:
            m = MMSMonitor("127.0.0.1", port, timeout=1)
            try:
                assert m._check_alive_once(None) is False
            finally:
                m.close()

    def test_mms_rejects_dr_to_identify(self):
        from oida.fuzz.monitors.industrial import MMSMonitor

        with _tcp_server(_mms_server(_COTP_DR)) as port:
            m = MMSMonitor("127.0.0.1", port, timeout=1)
            try:
                assert m._check_alive_once(None) is False
                assert m.connected is False
            finally:
                m.close()

    def test_mms_rejects_probe_echo(self):
        from oida.fuzz.monitors.industrial import MMSMonitor

        def handler(c):
            c.settimeout(2)
            c.recv(256)
            c.sendall(_COTP_CC)
            c.recv(512)
            c.sendall(_MMS_INITIATE_RESP)
            while True:
                d = c.recv(512)
                if not d:
                    return
                c.sendall(d)

        with _tcp_server(handler) as port:
            m = MMSMonitor("127.0.0.1", port, timeout=1)
            try:
                assert m._check_alive_once(None) is False
            finally:
                m.close()

    def test_mms_accepts_real_reply(self):
        from oida.fuzz.monitors.industrial import MMSMonitor

        with _tcp_server(_mms_server(_MMS_CONFIRMED_RESP)) as port:
            m = MMSMonitor("127.0.0.1", port, timeout=1)
            try:
                assert m._check_alive_once(None) is True
            finally:
                m.close()


class TestZ7MMSReconnectsAfterPeerClose:
    """Z7: when the server idle-closed the monitor's kept-alive MMS session,
    recv returned b"" and the monitor stayed "connected", so every later probe
    went to the dead socket and a live server was scored down (false crash).
    An empty recv must drop the session and the probe must reconnect."""

    def test_probe_reconnects_after_server_closes_session(self):
        from oida.fuzz.monitors.industrial import MMSMonitor

        conns = []

        def one_identify_then_close(c):
            conns.append(1)
            c.settimeout(2)
            c.recv(256)
            c.sendall(_COTP_CC)
            c.recv(512)
            c.sendall(_MMS_INITIATE_RESP)
            c.recv(512)
            c.sendall(_MMS_CONFIRMED_RESP)
            # Next probe arrives: idle-close instead of answering.
            c.recv(512)

        with _tcp_server(one_identify_then_close) as port:
            m = MMSMonitor("127.0.0.1", port, timeout=1)
            try:
                results = [m._check_alive_once(None) for _ in range(3)]
            finally:
                m.close()

        assert results == [True, True, True]
        assert len(conns) >= 2


def _closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _z9_monitor(name, port):
    from oida.fuzz.monitors import application, industrial, medical, network, opcua

    if name == "CustomSSLSocketMonitor":
        return network.CustomSSLSocketMonitor(
            SimpleNamespace(target_ip="127.0.0.1", target_port=port)
        )
    for mod in (industrial, opcua, medical, network, application):
        cls = getattr(mod, name, None)
        if cls is not None:
            return cls("127.0.0.1", port)
    raise AssertionError(name)


class TestZ9RefusedProbeIsDead:
    """Z9: these monitors never reported probe evidence, so a refused
    connection (process gone) was scored "unresponsive" instead of "dead",
    which doubles the recovery budget and adds a corroboration re-probe."""

    @pytest.mark.parametrize(
        "name",
        [
            "MMSMonitor",
            "IEC104Monitor",
            "OPCUAMonitor",
            "HL7Monitor",
            "SocketHealthMonitor",
            "CustomSSLSocketMonitor",
            "H2CSocketMonitor",
            "HTTPGetMonitor",
            "FTPCommandMonitor",
        ],
    )
    def test_refused_connection_scores_dead(self, name):
        m = _z9_monitor(name, _closed_port())
        m.timeout = 0.5
        try:
            assert m._check_alive_once(None) is False
            assert m._probe_verdict == "dead"
        finally:
            close = getattr(m, "close", None)
            if callable(close):
                close()

    def test_success_after_refused_scores_alive(self):
        from oida.fuzz.monitors.network import SocketHealthMonitor

        m = SocketHealthMonitor("127.0.0.1", _closed_port(), timeout=0.5)
        assert m._check_alive_once(None) is False
        assert m._probe_verdict == "dead"
        with _tcp_server(lambda c: None) as port:
            m.port = port
            assert m._check_alive_once(None) is True
        assert m._probe_verdict == "alive"


class TestZ10SeedZeroIsRecorded:
    """Z10: session metadata stored --seed 0 as "none" (truthiness test),
    so a seed-0 campaign could not be replayed deterministically."""

    @pytest.mark.parametrize("seed, expected", [(0, "0"), (7, "7"), (None, "none")])
    def test_seed_metadata(self, seed, expected):
        from oida.fuzz.core.database.mock import MockDatabase
        from oida.fuzz.core.session.manager import TestCaseManager

        config = SimpleNamespace(
            session_filename="unused",
            monitor_check_interval=10,
            protocol="modbus",
            seed=seed,
            options={},
            target_ip="127.0.0.1",
            target_port=502,
        )
        db = MockDatabase()
        TestCaseManager(SimpleNamespace(config=config, log=_FakeLog(), session=None), database=db)
        assert db.get_all_metadata()["seed"] == expected


class TestZ11OpcuaShortErrIsParsed:
    """Z11: the 28-byte ACK length floor ran before the ERR branch, so a
    minimal 16-byte ERR (header + StatusCode + null Reason) was logged as
    "too short for ACK" and the server's status code was lost."""

    def test_short_err_status_code_logged(self, monkeypatch):
        import struct

        from oida.fuzz.monitors.opcua import OPCUAMonitor

        m = OPCUAMonitor("127.0.0.1", 4840)
        msgs = []
        monkeypatch.setattr(m.logger, "warning", msgs.append)
        err = b"ERRF" + struct.pack("<I", 16) + struct.pack("<I", 0x80830000)
        err += struct.pack("<i", -1)
        assert m._parse_acknowledge(err) is False
        assert any("StatusCode=0x80830000" in s for s in msgs), msgs
