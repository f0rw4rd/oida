"""Round-2 regression: EIP RegisterSession transport errors must trigger retry."""

import socket
import struct

import pytest

from oida.fuzz.core.connections.tcp import ResilientTCPConnection
from oida.fuzz.protocols.ethernetip import EIPSessionConnection


class _Sock:
    def __init__(self, send_exc=None, reply=b""):
        self.send_exc = send_exc
        self.reply = reply

    def sendall(self, data):
        if self.send_exc:
            raise self.send_exc

    def recv(self, n):
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


def _conn(sock, calls):
    c = EIPSessionConnection("127.0.0.1", 1, on_session=calls.append, max_retries=1, retry_delay=0)
    c._sock = sock
    return c


@pytest.mark.parametrize(
    "sock",
    [
        _Sock(send_exc=OSError("Connection reset by peer")),
        _Sock(reply=socket.timeout("timed out")),
        _Sock(reply=b""),
    ],
)
def test_transport_failure_raises(sock, monkeypatch):
    calls = []
    c = _conn(sock, calls)
    monkeypatch.setattr(ResilientTCPConnection, "_open_socket", lambda self: None)
    monkeypatch.setattr(ResilientTCPConnection, "_connect_socket", lambda self: None)
    monkeypatch.setattr(ResilientTCPConnection, "close", lambda self: None)
    with pytest.raises((OSError, ConnectionError)):
        c.open()
    assert calls == []
    assert not c.handshake_complete


def test_rejected_register_keeps_handle_zero():
    calls = []
    reply = struct.pack("<HHII8sIHH", 0x0065, 4, 0x1234, 1, b"\0" * 8, 0, 1, 0)
    _conn(_Sock(reply=reply), calls)._perform_handshake()
    assert calls == [0]


def test_accepted_register_sets_handle():
    calls = []
    reply = struct.pack("<HHII8sIHH", 0x0065, 4, 0x1234, 0, b"\0" * 8, 0, 1, 0)
    _conn(_Sock(reply=reply), calls)._perform_handshake()
    assert calls == [0x1234]
