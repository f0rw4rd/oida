"""Regression tests for HTTP2Fuzzer transport handling (ALPN, -R preface replay)."""

import socket
import ssl
import subprocess
import threading
import time

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections.tcp import RealConnectionFactory
from oida.fuzz.protocols.http2 import HTTP2Fuzzer

PRE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def _cfg(port, **kw):
    cfg = FuzzerConfig(
        target_ip="127.0.0.1", target_port=port, protocol_type=ProtocolType.TCP, enumerate=False
    )
    cfg.log_session = False
    cfg.console_output = False
    cfg.skip_pre_send_checks = True
    cfg.web_interface = False
    for k, v in kw.items():
        setattr(cfg, k, v)
    return cfg


@pytest.fixture
def alpn_server(tmp_path):
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
         "-out", str(crt), "-days", "1", "-subj", "/CN=localhost"],
        check=True, capture_output=True,
    )  # fmt: skip
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(10)
    selected = []

    def run():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                s = ctx.wrap_socket(c, server_side=True)
                selected.append(s.selected_alpn_protocol())
                s.settimeout(0.5)
                try:
                    s.recv(100)
                except Exception:
                    pass
                s.close()
            except Exception:
                c.close()

    threading.Thread(target=run, daemon=True).start()
    yield srv.getsockname()[1], selected
    srv.close()


def test_tls_data_connection_negotiates_h2(alpn_server):
    port, selected = alpn_server
    f = HTTP2Fuzzer(_cfg(port, tls_enabled=True), RealConnectionFactory())
    conn = f._create_socket()
    conn.open()
    conn.close()
    time.sleep(0.3)
    assert selected == ["h2"]


def test_tls_monitor_negotiates_h2(alpn_server):
    port, selected = alpn_server
    f = HTTP2Fuzzer(_cfg(port, tls_enabled=True), RealConnectionFactory())
    (mon,) = f._get_monitors()
    mon._check_alive_once()
    time.sleep(0.3)
    assert selected and selected[0] == "h2"


def test_reuse_mode_reconnect_replays_preface():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(10)
    port = srv.getsockname()[1]
    received = []

    def run():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            c.settimeout(1.0)
            buf = b""
            try:
                while len(buf) < 51:
                    d = c.recv(4096)
                    if not d:
                        break
                    buf += d
            except Exception:
                pass
            received.append(buf)
            c.close()

    threading.Thread(target=run, daemon=True).start()
    f = HTTP2Fuzzer(
        _cfg(port, reuse_target_connection=True, recv_timeout=0.3), RealConnectionFactory()
    )
    f.session  # lazy: builds the session and the preface node
    conn = f._create_socket()
    conn.open()
    conn.close()
    conn.open()  # what _reconnect does after the server dropped us
    time.sleep(1.0)
    conn.close()
    srv.close()
    # reuse mode never transmits the preface node, so every open sends it
    assert received[0].startswith(PRE)
    assert received[1].startswith(PRE)
