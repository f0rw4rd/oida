"""Regression tests for the SMTP fuzzer pre-fuzz STARTTLS/AUTH handshake.

A fake SMTP server logs the commands seen per TCP connection so the tests
assert what actually reaches the wire.
"""

import socket
import threading
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.protocols.smtp import SMTPFuzzer


class FakeSMTP:
    def __init__(self):
        self.conns = []  # list of command lists, one per TCP connection
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(10)
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            cmds = []
            self.conns.append(cmds)
            threading.Thread(target=self._handle, args=(c, cmds), daemon=True).start()

    def _handle(self, c, cmds):
        c.settimeout(5)
        c.sendall(b"220 fake ESMTP\r\n")
        f = c.makefile("rb")
        try:
            while True:
                line = f.readline()
                if not line:
                    break
                cmd = line.strip().decode("latin1")
                cmds.append(cmd)
                u = cmd.upper()
                if u.startswith("EHLO"):
                    c.sendall(b"250-fake\r\n250 AUTH LOGIN\r\n")
                elif u.startswith("AUTH LOGIN"):
                    c.sendall(b"334 VXNlcm5hbWU6\r\n")
                    cmds.append(f.readline().strip().decode())
                    c.sendall(b"334 UGFzc3dvcmQ6\r\n")
                    cmds.append(f.readline().strip().decode())
                    c.sendall(b"235 ok\r\n")
                elif u.startswith("STARTTLS"):
                    c.sendall(b"220 go ahead\r\n")
                elif u.startswith("QUIT"):
                    c.sendall(b"221 bye\r\n")
                    break
                else:
                    c.sendall(b"250 ok\r\n")
        except Exception:
            pass
        finally:
            c.close()

    def auth_conns(self):
        return [c for c in self.conns if any(x.startswith("AUTH LOGIN") for x in c)]


@pytest.fixture
def server():
    s = FakeSMTP()
    yield s
    s.srv.close()


def _fuzzer(port, **opts):
    cfg = FuzzerConfig(target_ip="127.0.0.1", target_port=port, protocol_type=ProtocolType.TCP)
    cfg.protocol_options = opts
    return SMTPFuzzer(cfg, connection_factory=None)


def _wait(pred, t=3.0):
    end = time.time() + t
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.02)
    return pred()


def _pre_send_callbacks(fuzzer):
    return list(fuzzer.session._callback_monitor.on_pre_send)


def test_fuzz_all_runs_auth_without_prebuilt_state_machine(server):
    """fuzz_all must build the state machine itself, then actually AUTH."""
    fuzzer = _fuzzer(server.port, use_auth=True)
    assert fuzzer.state_machine is None
    with patch("oida.fuzz.core.base_fuzzer.BaseFuzzer.fuzz_all"):
        fuzzer.fuzz_all()
    assert _wait(lambda: server.auth_conns())


def test_fuzz_all_runs_starttls_sequence_without_prebuilt_state_machine(server):
    fuzzer = _fuzzer(server.port, use_starttls=True)
    with (
        patch.object(fuzzer, "_run_starttls_sequence") as run_seq,
        patch("oida.fuzz.core.base_fuzzer.BaseFuzzer.fuzz_all"),
    ):
        fuzzer.fuzz_all()
    assert run_seq.called


def test_each_fuzz_connection_is_authenticated(server):
    """AUTH must be sent on the boofuzz connection itself, once per connection."""
    fuzzer = _fuzzer(server.port, use_auth=True)
    with patch("oida.fuzz.core.base_fuzzer.BaseFuzzer.fuzz_all"):
        fuzzer.fuzz_all()
    pre_send = _pre_send_callbacks(fuzzer)[-1]
    assert _wait(lambda: len(server.auth_conns()) == 1)  # preflight
    preflight_conns = len(server.conns)

    def fresh_conn():
        s = socket.create_connection(("127.0.0.1", server.port), timeout=5)
        return SimpleNamespace(_sock=s)

    conn1 = fresh_conn()
    target = SimpleNamespace(_target_connection=conn1)
    pre_send(target, None, None, conn1._sock)
    pre_send(target, None, None, conn1._sock)  # same socket: no second handshake
    assert _wait(lambda: len(server.conns) > preflight_conns)
    mine = server.conns[preflight_conns]
    assert _wait(lambda: any(x.startswith("AUTH LOGIN") for x in mine))
    assert sum(x.startswith("AUTH LOGIN") for x in mine) == 1
    conn1._sock.send(b"MAIL FROM:<a@b>\r\n")  # socket must still be usable and open

    conn2 = fresh_conn()  # reconnect gives a new socket: must re-authenticate
    pre_send(SimpleNamespace(_target_connection=conn2), None, None, conn2._sock)
    assert _wait(lambda: len(server.auth_conns()) == 3)  # preflight + 2 fuzz connections
    conn1._sock.close()
    conn2._sock.close()


def test_starttls_wrapped_socket_replaces_connection_socket(server):
    """After the TLS upgrade the wrapped socket must carry the fuzz payloads."""
    fuzzer = _fuzzer(server.port, use_starttls=True)
    wrappers = []

    class Wrapper:
        def __init__(self, sock):
            self._s = sock

        def __getattr__(self, name):
            return getattr(self._s, name)

    def fake_tls():
        wrappers.append(Wrapper(fuzzer._auth_sock))
        fuzzer._auth_sock = wrappers[-1]
        fuzzer._auth_sock_is_secure = True
        return True

    with (
        patch.object(fuzzer, "_perform_ssl_handshake", side_effect=fake_tls),
        patch.object(fuzzer, "_validate_tls_connection", return_value=True),
        patch("oida.fuzz.core.base_fuzzer.BaseFuzzer.fuzz_all"),
    ):
        fuzzer.fuzz_all()
        pre_send = _pre_send_callbacks(fuzzer)[-1]
        s = socket.create_connection(("127.0.0.1", server.port), timeout=5)
        conn = SimpleNamespace(_sock=s)
        pre_send(SimpleNamespace(_target_connection=conn), None, None, s)
    assert conn._sock is wrappers[-1]
    assert conn._sock is not s
    s.close()
