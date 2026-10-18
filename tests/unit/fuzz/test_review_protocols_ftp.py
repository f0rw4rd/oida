"""Regression tests for the FTP fuzzer review findings."""

import socket
import ssl
import struct
import subprocess
import threading
import time

import pytest
from boofuzz.exception import BoofuzzTargetConnectionReset

from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.protocols.ftp import FTPConnection, FTPFuzzer, FTPSConnection


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    d = tmp_path_factory.mktemp("cert")
    r = subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            f"{d}/k",
            "-out",
            f"{d}/c",
            "-subj",
            "/CN=l",
            "-days",
            "1",
        ],
        capture_output=True,
    )
    if r.returncode != 0:
        pytest.skip("openssl unavailable")
    return f"{d}/c", f"{d}/k"


def _ftps_server(cert, mode):
    """Explicit-FTPS server: 220, AUTH TLS, PBSZ, PROT, then `mode` after one command."""
    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen(5)
    log = []

    def run():
        try:
            c, _ = ls.accept()
            c.sendall(b"220 hi\r\n")
            log.append(c.recv(100))
            c.sendall(b"234 ok\r\n")
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*cert)
            c = ctx.wrap_socket(c, server_side=True)
            for _ in range(2):
                log.append(c.recv(100))
                c.sendall(b"200 ok\r\n")
            log.append(c.recv(100))
            if mode == "silent":
                time.sleep(5)
            elif mode == "rst":
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                c.close()
        except Exception as e:
            log.append(repr(e))

    threading.Thread(target=run, daemon=True).start()
    return ls, ls.getsockname()[1], log


class TestFTPSConnectionErrorMapping:
    def test_silent_target_recv_returns_empty(self, cert):
        ls, port, _ = _ftps_server(cert, "silent")
        c = FTPSConnection("127.0.0.1", port, send_timeout=1.0, recv_timeout=1.0)
        c.open()
        try:
            c.send(b"XXXX\r\n")
            t0 = time.time()
            assert c.recv(100) == b""
            assert time.time() - t0 < 4
        finally:
            c.close()
            ls.close()

    def test_reset_target_raises_boofuzz_reset(self, cert):
        ls, port, _ = _ftps_server(cert, "rst")
        c = FTPSConnection("127.0.0.1", port, send_timeout=1.0, recv_timeout=1.0)
        c.open()
        try:
            c.send(b"XXXX\r\n")
            with pytest.raises(BoofuzzTargetConnectionReset):
                c.recv(100)
        finally:
            c.close()
            ls.close()


def _fuzzer(tmp_path, **kw):
    cfg = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=21,
        session_filename=str(tmp_path / "s"),
        enumerate=False,
        web_interface=False,
        log_session=False,
        **kw,
    )
    return FTPFuzzer(config=cfg)


def _names(session):
    return {n.name for n in session.nodes.values()}


class TestFTPSSessionStartup:
    def test_session_builds_with_real_factory_and_no_socket_traffic(self, tmp_path):
        # Real (non-mock) factory: no connection exists at session build time, so
        # the state machine must not drive the TLS upgrade on it.
        f = _fuzzer(tmp_path, protocol_options={"use_tls": True})
        _ = f.session
        assert "AUTHENTICATED" in f.state_machine.states

    def test_tls_states_do_not_resend_on_secured_connection(self, tmp_path):
        f = _fuzzer(tmp_path, protocol_options={"use_tls": True})
        sent = []

        class Secure:
            is_secure = True

            def send(self, d):
                sent.append(d)

            def recv(self, n):
                return b"503 no\r\n"

        class T:
            _target_connection = Secure()

        f.session.targets = [T()]
        assert f._send_auth_tls() is True
        assert f._perform_ssl_handshake() is True
        assert f._send_pbsz() is True
        assert f._send_prot() is True
        assert sent == []


class TestResilientMode:
    @pytest.mark.parametrize("tls", [False, True])
    def test_reuse_target_connection_enables_resilient(self, tmp_path, tls):
        f = _fuzzer(tmp_path, reuse_target_connection=True, protocol_options={"use_tls": tls})
        conn = f._create_socket()
        assert isinstance(conn, FTPSConnection if tls else FTPConnection)
        assert conn.resilient is True


class TestDataChannelOptIn:
    def test_default_has_no_dc_nodes(self, tmp_path):
        names = _names(_fuzzer(tmp_path).session)
        assert not any(n.startswith("DC_") for n in names)

    def test_explicit_false_has_no_dc_nodes(self, tmp_path):
        f = _fuzzer(tmp_path, protocol_options={"datachannel_attacks": False})
        assert not any(n.startswith("DC_") for n in _names(f.session))

    def test_flag_enables(self, tmp_path):
        f = _fuzzer(tmp_path, protocol_options={"datachannel_attacks": True})
        assert "DC_Traversal_STOR" in _names(f.session)

    def test_explicit_enable_whitelist_enables(self, tmp_path):
        f = _fuzzer(tmp_path, enabled_requests=["FTP_DC_Path_Traversal"])
        names = _names(f.session)
        assert "DC_Traversal_STOR" in names
        assert "DC_Overflow_STOR" not in names
