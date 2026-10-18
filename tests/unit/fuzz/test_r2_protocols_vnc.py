"""Round 2 regression: a failed VNC handshake must stop the payload.

boofuzz swallows exceptions raised from pre_send callbacks and sends the
fuzz payload anyway, so the callback has to break the socket instead.
"""

import socket
import threading
from unittest.mock import MagicMock, patch

import pytest

from oida.fuzz.core.base_fuzzer import BaseFuzzer
from oida.fuzz.protocols.vnc import VNCFuzzer

pytestmark = pytest.mark.core


def test_failed_handshake_payload_cannot_reach_server():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    received = []

    def serve():
        c, _ = srv.accept()
        c.settimeout(1)
        try:
            while d := c.recv(100):
                received.append(d)
        except OSError:
            pass
        c.close()

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    cli = socket.create_connection(srv.getsockname())

    f = object.__new__(VNCFuzzer)
    f.vnc_version = "003.008"
    f.security_type = None
    f.log = MagicMock()
    f.use_auth = True
    f.state_machine = MagicMock()
    f._preflight_auth_check = lambda: None
    f._handshake_on_socket = lambda s: False
    sess = MagicMock()
    sess._callback_monitor.on_pre_send = []
    with (
        patch.object(VNCFuzzer, "session", new=sess, create=True),
        patch.object(BaseFuzzer, "fuzz_all", lambda self: None),
    ):
        f.fuzz_all()
    cb = sess._callback_monitor.on_pre_send[0]

    target = MagicMock()
    target._target_connection._sock = cli
    try:
        try:
            cb(target, None, None, None)  # boofuzz swallows anything raised here
        except Exception:
            pass
        # what boofuzz does next: send the payload on the same socket
        with pytest.raises(OSError) as ei:
            cli.send(b"PAYLOAD")
        assert ei.value.errno == 32  # EPIPE -> BoofuzzTargetConnectionReset
    finally:
        cli.close()
        th.join(2)
        srv.close()
    assert received == []
