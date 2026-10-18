"""Regression tests for fuzz/monitors/application.py review findings."""

import socket
import ssl
import subprocess
import threading

import pytest

from oida.fuzz.monitors.application import FTPCommandMonitor, SMTPCommandMonitor


@pytest.fixture
def tls_banner_server(tmp_path):
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(crt), "-days", "1", "-subj", "/CN=localhost",
        ],
        check=True,
        capture_output=True,
    )  # fmt: skip
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def serve():
        while True:
            try:
                c, _ = srv.accept()
                c.settimeout(3)
                t = ctx.wrap_socket(c, server_side=True)
                t.send(b"220 hi\r\n")
                t.recv(100)
                t.send(b"257 ok\r\n")
                t.close()
            except Exception:
                if srv.fileno() == -1:
                    return

    threading.Thread(target=serve, daemon=True).start()
    yield srv.getsockname()[1]
    srv.close()


@pytest.mark.parametrize("cls", [FTPCommandMonitor, SMTPCommandMonitor])
def test_banner_monitor_speaks_implicit_tls(cls, tls_banner_server):
    m = cls(host="127.0.0.1", port=tls_banner_server, timeout=3, use_ssl=True)
    assert m._send_command("X") == b"257 ok\r\n"


def test_banner_monitor_plaintext_fails_against_tls(tls_banner_server):
    m = FTPCommandMonitor(host="127.0.0.1", port=tls_banner_server, timeout=1)
    assert m._send_command("X") is None
