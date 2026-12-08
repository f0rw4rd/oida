"""VNC fuzz connections handshake inside open(), so resilient reconnects stay authenticated.

Regression: ResilientTCPConnection reconnects from inside send() and re-sends the
payload on the new socket after boofuzz's pre_send callbacks ran. Without a
handshake on open() that payload hit an unauthenticated server and every
following case got a closed socket.
"""

from unittest.mock import MagicMock

import pytest
from boofuzz import exception as bz

from oida.fuzz.core.base_fuzzer import BaseFuzzer
from oida.fuzz.core.connections.tcp import ResilientTCPConnection
from oida.fuzz.protocols.vnc import VNCFuzzer, VNCHandshakeConnection


def _fuzzer(handshake_ok=True):
    f = object.__new__(VNCFuzzer)
    f.use_auth = True
    f.log = MagicMock()
    f.state_machine = MagicMock()
    f._vnc_authenticated_sock = None
    f.handshakes = []

    def handshake(sock):
        f.handshakes.append(sock)
        return handshake_ok

    f._handshake_on_socket = handshake
    return f


@pytest.fixture
def upgraded(monkeypatch):
    """A plain resilient connection run through VNCFuzzer._create_socket."""
    f = _fuzzer()
    plain = ResilientTCPConnection("127.0.0.1", 1)
    monkeypatch.setattr(BaseFuzzer, "_create_socket", lambda self: plain)
    return f, VNCFuzzer._create_socket(f)


def test_create_socket_wires_handshake_into_open(monkeypatch, upgraded):
    f, conn = upgraded
    assert isinstance(conn, VNCHandshakeConnection)
    monkeypatch.setattr(ResilientTCPConnection, "open", lambda self: setattr(self, "_sock", "S1"))
    conn.open()
    assert f.handshakes == ["S1"]
    assert f._vnc_authenticated_sock == "S1"
    f.state_machine.set_state_no_setup.assert_called_with("AUTHENTICATED")


def test_every_reopen_handshakes_the_new_socket(monkeypatch, upgraded):
    f, conn = upgraded
    socks = iter(["A", "B"])
    monkeypatch.setattr(
        ResilientTCPConnection, "open", lambda self: setattr(self, "_sock", next(socks))
    )
    conn.open()
    conn.open()  # what _reconnect() does after an RST/EPIPE
    assert f.handshakes == ["A", "B"]
    assert f._vnc_authenticated_sock == "B"


def test_failed_handshake_fails_the_open_not_the_campaign(monkeypatch, upgraded):
    f, conn = upgraded
    f._handshake_on_socket = lambda sock: False
    monkeypatch.setattr(ResilientTCPConnection, "open", lambda self: setattr(self, "_sock", "S"))
    closed = []
    monkeypatch.setattr(ResilientTCPConnection, "close", lambda self: closed.append(True))
    with pytest.raises(bz.BoofuzzTargetConnectionFailedError):
        conn.open()
    assert closed
    assert f._vnc_authenticated_sock is None
