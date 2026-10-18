"""Regression tests for review findings in oida.fuzz.core.auth."""

import socket

from oida.fuzz.core.auth import MQTTAuthenticator, UsernamePasswordAuth


class _StreamConn:
    """MQTT-side fake: recv(n) pops at most n bytes, optionally in tiny chunks."""

    def __init__(self, data: bytes, chunk: int = 0):
        self.buf = bytearray(data)
        self.chunk = chunk
        self.sent = []

    def send(self, data):
        self.sent.append(data)

    def recv(self, n):
        if self.chunk:
            n = min(n, self.chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out


V5_CONNACK = b"\x20\x07\x00\x00\x05\x24\x01\x25\x01"
PINGRESP = b"\xd0\x00"


class TestMqttConnackFullyConsumed:
    def test_v5_connack_properties_do_not_leak_into_next_read(self):
        conn = _StreamConn(V5_CONNACK + PINGRESP)
        auth = MQTTAuthenticator(protocol_version=5)
        assert auth.authenticate(conn) is True
        assert bytes(conn.buf) == PINGRESP
        assert auth.validate(conn) is True

    def test_v311_connack_unchanged(self):
        conn = _StreamConn(b"\x20\x02\x00\x00" + PINGRESP)
        auth = MQTTAuthenticator(protocol_version=4)
        assert auth.authenticate(conn) is True
        assert bytes(conn.buf) == PINGRESP

    def test_split_connack_is_reassembled(self):
        conn = _StreamConn(V5_CONNACK, chunk=1)
        assert MQTTAuthenticator(protocol_version=5).authenticate(conn) is True
        assert not conn.buf

    def test_v5_refusal_still_detected(self):
        conn = _StreamConn(b"\x20\x03\x00\x86\x00")
        assert MQTTAuthenticator(protocol_version=5).authenticate(conn) is False
        assert not conn.buf


class _FtpConn:
    """Fake enforcing expected_codes like StatefulConnection._send_command."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.sent = []

    def _send_command(self, cmd, expected_codes=None, timeout=5.0):
        self.sent.append(cmd)
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        if expected_codes and reply not in expected_codes:
            raise ConnectionError(f"Expected {expected_codes}, got {reply}")
        return reply, ""


class TestUsernamePasswordCodes:
    def test_230_at_user_means_logged_in_and_pass_not_sent(self):
        conn = _FtpConn([230])
        assert UsernamePasswordAuth("anonymous", "x").authenticate(conn) is True
        assert conn.sent == [b"USER anonymous\r\n"]

    def test_232_at_pass_is_success(self):
        conn = _FtpConn([331, 232])
        assert UsernamePasswordAuth("u", "p").authenticate(conn) is True

    def test_530_at_pass_is_failure(self):
        conn = _FtpConn([331, 530])
        assert UsernamePasswordAuth("u", "p").authenticate(conn) is False


class TestUsernamePasswordTransientErrors:
    def test_one_timeout_is_retried(self):
        conn = _FtpConn([socket.timeout("timed out"), 331, 230])
        assert UsernamePasswordAuth("u", "p").authenticate(conn) is True
        assert len(conn.sent) == 3

    def test_timeout_twice_fails(self):
        conn = _FtpConn([socket.timeout("t"), socket.timeout("t")])
        assert UsernamePasswordAuth("u", "p").authenticate(conn) is False

    def test_refusal_is_not_retried(self):
        conn = _FtpConn([530, 331, 230])
        assert UsernamePasswordAuth("u", "p").authenticate(conn) is False
        assert len(conn.sent) == 1
