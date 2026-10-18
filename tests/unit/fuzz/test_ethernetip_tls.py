"""EtherNet/IP --tls (CIP Security) must use a TLS transport and keep session tracking.

Regression guard: _create_socket always returned a plaintext EIPSessionConnection
and the state-machine probe used a raw socket, so --tls fuzzed in cleartext.
"""

import socket
import ssl
import struct
import subprocess
import threading

import pytest
from boofuzz import SSLSocketConnection

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS
from oida.fuzz.protocols import ethernetip
from oida.fuzz.protocols.ethernetip import EIPSessionConnection
from tests.service_gate import require_service

HANDLE = 0x1234ABCD


def _config(port, tls):
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=port,
        protocol_type=ProtocolType.TCP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    config.tls_enabled = tls
    return config


def _build(port, tls):
    cls = PROTOCOL_FUZZERS["ethernetip"]
    if cls is None:
        require_service("ethernetip fuzzer not available (optional dependency)")
    return cls(config=_config(port, tls), connection_factory=MockConnectionFactory())


@pytest.fixture
def tls_server(tmp_path):
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
         "-out", str(crt), "-days", "1", "-subj", "/CN=localhost"],
        check=True, capture_output=True,
    )  # fmt: skip
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    seen = {"registers": 0, "plaintext": 0}
    stop = threading.Event()

    def handle(conn):
        try:
            with ctx.wrap_socket(conn, server_side=True) as tls:
                req = tls.recv(1024)
                if len(req) >= 24 and struct.unpack_from("<H", req)[0] == 0x0065:
                    seen["registers"] += 1
                    tls.sendall(struct.pack("<HHII8sIHH", 0x0065, 4, HANDLE, 0, b"\0" * 8, 0, 1, 0))
        except ssl.SSLError:
            seen["plaintext"] += 1
        except OSError:
            pass

    def loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    yield srv.getsockname()[1], seen
    stop.set()
    t.join(2)
    srv.close()


def test_plaintext_connection_unchanged():
    conn = _build(44818, False)._create_socket()
    assert type(conn) is EIPSessionConnection
    assert not isinstance(conn, SSLSocketConnection)


def test_tls_connection_is_ssl_with_session_logic():
    conn = _build(2221, True)._create_socket()
    assert isinstance(conn, SSLSocketConnection)
    assert isinstance(conn, getattr(ethernetip, "EIPSessionMixin", ()))
    assert not isinstance(conn, EIPSessionConnection)


def test_tls_open_registers_session_inside_tls(tls_server):
    port, seen = tls_server
    fuzzer = _build(port, True)
    # The state-machine probe must use TLS too.
    fuzzer._define_state_machine()
    assert seen["plaintext"] == 0
    assert fuzzer.session_handle == HANDLE
    fuzzer.session_handle = 0
    conn = fuzzer._create_socket()
    conn.open()
    try:
        assert fuzzer.session_handle == HANDLE
        assert fuzzer.session_established
        assert isinstance(conn._sock, ssl.SSLSocket)
    finally:
        conn.close()
    assert seen["registers"] >= 2
    assert seen["plaintext"] == 0
