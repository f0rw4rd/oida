"""Round-2 regression tests for the SMTP fuzzer."""

import socket
import threading
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.protocols.smtp import SMTPFuzzer


def _fuzzer(port=2525, **kw):
    cfg = FuzzerConfig(
        target_ip="127.0.0.1", target_port=port, protocol_type=ProtocolType.TCP, **kw
    )
    cfg.protocol_options = {"use_auth": True}
    return SMTPFuzzer(cfg, connection_factory=None)


def test_create_socket_uses_connection_factory_for_tls():
    from boofuzz.connections.ssl_socket_connection import SSLSocketConnection

    f = _fuzzer(465, tls_enabled=True)
    assert isinstance(f._create_socket(), SSLSocketConnection)


def test_create_socket_uses_injected_factory():
    from oida.fuzz.core.connections.base import MockConnectionFactory

    cfg = FuzzerConfig(target_ip="127.0.0.1", target_port=25, protocol_type=ProtocolType.TCP)
    f = SMTPFuzzer(cfg, connection_factory=MockConnectionFactory())
    assert type(f._create_socket()).__name__ == "MockConnection"


def test_failed_handshake_closes_socket_and_is_retried():
    """boofuzz swallows pre_send exceptions, so the socket must be closed and the
    failure must not be sticky."""
    from tests.unit.fuzz.test_review_protocols_smtp import FakeSMTP

    srv = FakeSMTP()
    f = _fuzzer(srv.port)
    with patch("oida.fuzz.core.base_fuzzer.BaseFuzzer.fuzz_all"):
        f.fuzz_all()
    srv.srv.close()
    pre_send = f.session._callback_monitor.on_pre_send[-1]

    a, b = socket.socketpair()
    conn1 = SimpleNamespace(_sock=a)
    results = iter([False, True])
    calls = []

    def fake_hs(conn):
        calls.append(conn)
        return next(results)

    with patch.object(f, "_handshake_on_fuzz_connection", side_effect=fake_hs):
        with pytest.raises(ConnectionError):
            pre_send(SimpleNamespace(_target_connection=conn1), None, None, a)
        assert a.fileno() == -1  # payload cannot be sent on this socket
        c, d = socket.socketpair()
        conn2 = SimpleNamespace(_sock=c)
        pre_send(SimpleNamespace(_target_connection=conn2), None, None, c)  # retried, no raise
    assert len(calls) == 2
    for s in (b, c, d):
        s.close()


def test_auth_socket_wraps_tls_when_enabled():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    seen = []

    def serve():
        c, _ = srv.accept()
        c.settimeout(3)
        try:
            seen.append(c.recv(1))
        finally:
            c.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    f = _fuzzer(port, tls_enabled=True)
    try:
        f._get_auth_socket()
    except Exception:
        pass  # server never completes the TLS handshake
    t.join(5)
    srv.close()
    assert seen
    assert seen[0] == b"\x16"  # TLS ClientHello record, not plaintext
