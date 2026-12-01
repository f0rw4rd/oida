"""MMS/TASE.2 --tls must still do the COTP CR/CC handshake (inside TLS)."""

import shutil
import socket
import ssl
import subprocess
import threading

import pytest
from boofuzz import SSLSocketConnection

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.protocols.mms import MMSFuzzer
from oida.fuzz.protocols.tase2 import TASE2Fuzzer

FUZZERS = [MMSFuzzer, TASE2Fuzzer]


def _make(cls, tls, port=102):
    cfg = FuzzerConfig(
        protocol="mms" if cls is MMSFuzzer else "tase2",
        protocol_type=ProtocolType.TCP,
        target_ip="127.0.0.1",
        target_port=port,
        tls_enabled=tls,
    )
    return cls(cfg)


@pytest.mark.parametrize("cls", FUZZERS)
def test_plaintext_connection_does_cotp(cls):
    conn = _make(cls, False)._create_socket()
    assert hasattr(conn, "_cotp_handshake")
    assert not isinstance(conn, SSLSocketConnection)


@pytest.mark.parametrize("cls", FUZZERS)
def test_tls_connection_does_cotp(cls):
    conn = _make(cls, True)._create_socket()
    assert isinstance(conn, SSLSocketConnection)
    assert hasattr(conn, "_cotp_handshake")


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl needed for loopback cert")
@pytest.mark.parametrize("cls", FUZZERS)
def test_tls_open_sends_cr_and_accepts_cc(cls, tmp_path):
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
    srv.listen(1)
    port = srv.getsockname()[1]
    seen = {}

    def serve():
        c, _ = srv.accept()
        with ctx.wrap_socket(c, server_side=True) as t:
            seen["cr"] = t.recv(64)
            # TPKT + COTP CC (0xD0)
            t.sendall(bytes.fromhex("0300000b06d00000000000"))
            # association Initiate -> session ACCEPT + AARE
            seen["init"] = t.recv(4096)
            t.sendall(bytes.fromhex("0300001002f0800e0605061301610230"))

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    conn = _make(cls, True, port)._create_socket()
    try:
        conn.open()
    finally:
        conn.close()
        th.join(5)
        srv.close()
    assert seen["cr"][0] == 0x03 and (seen["cr"][5] & 0xF0) == 0xE0
