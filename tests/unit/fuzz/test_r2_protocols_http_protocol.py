"""Round-2 regressions for fuzz/protocols/http_protocol.py."""

import socket
import ssl
import subprocess
import threading
import time

import pytest

pytest.importorskip("boofuzz")

from oida.fuzz.core.config import FuzzerConfig  # noqa: E402
from oida.fuzz.protocols.http_protocol import HTTPFuzzer  # noqa: E402

RESP = b"HTTP/1.1 200 OK\r\nAllow: GET, POST, PROPFIND\r\nContent-Length: 0\r\n\r\n"


@pytest.fixture
def tls_server(tmp_path):
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    try:
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
             "-out", str(crt), "-days", "1", "-subj", "/CN=localhost"],
            check=True, capture_output=True,
        )  # fmt: skip
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("openssl unavailable")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(20)
    got = []
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                continue
            c.settimeout(2)
            try:
                t = ctx.wrap_socket(c, server_side=True)
                got.append(t.recv(4096))
                t.sendall(RESP)
                t.close()
            except Exception as e:  # cleartext client -> handshake error
                got.append(e)
                c.close()

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    yield srv.getsockname()[1], got
    stop.set()
    th.join(2)
    srv.close()


def test_tls_probe_and_fuzz_socket_speak_tls(tls_server):
    port, got = tls_server
    cfg = FuzzerConfig(target_ip="127.0.0.1", target_port=port, tls_enabled=True)
    f = HTTPFuzzer(cfg)
    # the capability probe went over TLS: server decrypted HTTP, no handshake error
    assert any(isinstance(g, bytes) and g.startswith(b"OPTIONS") for g in got), got
    assert "POST" in f.capabilities["methods"]
    got.clear()
    s = f._create_socket()
    s.open()
    s.send(b"GET / HTTP/1.1\r\n\r\n")
    time.sleep(0.5)
    s.close()
    assert any(isinstance(g, bytes) and g.startswith(b"GET /") for g in got), got


def test_plain_socket_without_tls():
    cfg = FuzzerConfig(target_ip="127.0.0.1", target_port=1, tls_enabled=False)
    f = HTTPFuzzer.__new__(HTTPFuzzer)
    f.config = cfg
    assert type(f._create_socket()).__name__ == "TCPSocketConnection"
