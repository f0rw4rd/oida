"""Regression tests for the VNC fuzzer review findings.

Covers the per-connection RFB handshake, the transient-failure latch, the
SecurityResult rules per RFB version (RFC 6143 7.1) and the wire layout of the
post-auth client messages (RFC 6143 7.5).
"""

import socket
import struct
from unittest.mock import MagicMock, patch

import pytest

import oida.fuzz.protocols.vnc as vnc_mod
from oida.fuzz.core.base_fuzzer import BaseFuzzer
from oida.fuzz.protocols.vnc import VNCFuzzer

pytestmark = pytest.mark.core


class ScriptedSock:
    """recv() serves a fixed byte script, then times out like a silent server."""

    def __init__(self, data: bytes):
        self._buf = data
        self.sent = b""

    def recv(self, n):
        if not self._buf:
            raise socket.timeout("timed out")
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def send(self, data):
        self.sent += data
        return len(data)


def _bare_fuzzer(version="003.008") -> VNCFuzzer:
    f = object.__new__(VNCFuzzer)
    f.vnc_version = version
    f.security_type = None
    f.log = MagicMock()
    f.use_auth = True
    f.state_machine = MagicMock()
    f._preflight_auth_check = lambda: None
    return f


def _capture_pre_send(f):
    sess = MagicMock()
    sess._callback_monitor.on_pre_send = []
    with (
        patch.object(VNCFuzzer, "session", new=sess, create=True),
        patch.object(BaseFuzzer, "fuzz_all", lambda self: None),
    ):
        f.fuzz_all()
    return sess._callback_monitor.on_pre_send[0]


def _target(raw_sock):
    """A boofuzz target whose connection has no _connection_generation."""

    class Conn:
        pass

    conn = Conn()
    conn._sock = raw_sock
    t = MagicMock()
    t._target_connection = conn
    return t, conn


class TestHandshakePerConnection:
    def test_every_new_socket_is_handshaken(self):
        f = _bare_fuzzer()
        seen = []
        f._handshake_on_socket = lambda s: seen.append(s) or True
        cb = _capture_pre_send(f)
        t, conn = _target(object())
        socks = []
        for _ in range(3):
            conn._sock = object()  # boofuzz opens a fresh socket per test case
            socks.append(conn._sock)
            cb(t, None, None, None)
        assert seen == socks

    def test_same_socket_is_handshaken_once(self):
        f = _bare_fuzzer()
        seen = []
        f._handshake_on_socket = lambda s: seen.append(s) or True
        cb = _capture_pre_send(f)
        t, _ = _target(object())
        for _ in range(3):
            cb(t, None, None, None)
        assert len(seen) == 1


class TestTransientFailure:
    def test_failed_handshake_blocks_that_case_only(self):
        f = _bare_fuzzer()
        results = iter([False, True])
        f._handshake_on_socket = lambda s: next(results)
        cb = _capture_pre_send(f)
        bad = MagicMock()
        t, conn = _target(bad)
        cb(t, None, None, None)  # boofuzz swallows raises, so no raise
        bad.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        conn._sock = object()  # server recovered, next case gets a new socket
        cb(t, None, None, None)  # must not raise


class TestSecurityResultByVersion:
    def test_none_on_37_has_no_security_result(self):
        f = _bare_fuzzer("003.007")
        f.security_type = "NONE"
        assert f._do_perform_auth(ScriptedSock(b"")) is True

    def test_none_on_38_reads_security_result(self):
        f = _bare_fuzzer("003.008")
        f.security_type = "NONE"
        assert f._do_perform_auth(ScriptedSock(b"\x00\x00\x00\x00")) is True
        assert f._do_perform_auth(ScriptedSock(b"\x00\x00\x00\x01")) is False

    def test_33_server_sends_a_4_byte_security_type(self):
        f = _bare_fuzzer("003.003")
        sock = ScriptedSock(struct.pack(">I", 1))  # NONE, no count byte, no list
        assert f._do_negotiate_security(sock) is True
        assert f.security_type == "NONE"
        assert sock.sent == b""  # 3.3 clients do not select a type
        assert f._do_perform_auth(sock) is True  # and no SecurityResult for NONE

    def test_33_vnc_auth_type(self):
        f = _bare_fuzzer("003.003")
        sock = ScriptedSock(struct.pack(">I", 2))
        assert f._do_negotiate_security(sock) is True
        assert f.security_type == "VNC_AUTH"

    def test_33_invalid_type_fails(self):
        f = _bare_fuzzer("003.003")
        msg = b"nope"
        sock = ScriptedSock(struct.pack(">II", 0, len(msg)) + msg)
        assert f._do_negotiate_security(sock) is False


@pytest.fixture(scope="module")
def postauth():
    reqs = {}
    orig = vnc_mod.Request

    def rec(name, *a, **k):
        r = orig(name, *a, **k)
        reqs[name] = r
        return r

    s = MagicMock()
    s.screen_width, s.screen_height = 1024, 768
    s.is_request_enabled = lambda n: True
    with patch.object(vnc_mod, "Request", rec):
        VNCFuzzer._define_postauth_protocol(s)
    return {n: bytes(r.render()) for n, r in reqs.items()}


class TestPostAuthWireLayout:
    def test_set_pixel_format(self, postauth):
        b = postauth["SetPixelFormat"]
        assert len(b) == 20
        assert b[0] == 0 and b[4] == 32 and b[5] == 24
        assert struct.unpack(">HHH", b[8:14]) == (255, 255, 255)
        assert tuple(b[14:17]) == (16, 8, 0)

    def test_set_encodings_count_matches_list(self, postauth):
        b = postauth["SetEncodings"]
        assert b[0] == 2
        (n,) = struct.unpack(">H", b[2:4])
        assert n >= 1 and len(b) == 4 + 4 * n

    def test_framebuffer_update_request(self, postauth):
        b = postauth["FramebufferUpdateRequest"]
        assert len(b) == 10
        assert struct.unpack(">HHHH", b[2:10]) == (0, 0, 1024, 768)

    def test_key_event(self, postauth):
        b = postauth["KeyEvent"]
        assert len(b) == 8
        assert struct.unpack(">I", b[4:8]) == (ord("a"),)

    def test_pointer_event(self, postauth):
        b = postauth["PointerEvent"]
        assert len(b) == 6
        assert b[1] == 0 and struct.unpack(">HH", b[2:6]) == (0, 0)

    def test_boundary_is_a_20_byte_zero_bpp_format(self, postauth):
        b = postauth["VNC_Boundary"]
        assert len(b) == 20
        assert b[4] == 0 and b[5] == 0
