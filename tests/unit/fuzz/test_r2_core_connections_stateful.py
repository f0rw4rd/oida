"""Round-2 regression tests for core/connections/stateful.py."""

import socket
import threading

import pytest
from boofuzz.exception import BoofuzzTargetConnectionFailedError

from oida.fuzz.core.connections.stateful import StatefulConnection


class _Banner(StatefulConnection):
    def _perform_handshake(self):
        self._consume_banner(expected_prefix=b"220", timeout=0.3)


def _listener(mode):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    held = []

    def run():
        try:
            while True:
                c, _ = srv.accept()
                if mode == "close":
                    c.close()
                else:
                    held.append(c)
        except OSError:
            pass

    threading.Thread(target=run, daemon=True).start()
    return srv, held


@pytest.mark.parametrize("mode", ["close", "silent"])
def test_handshake_exhaustion_is_boofuzz_conn_failure(mode):
    srv, held = _listener(mode)
    try:
        conn = _Banner("127.0.0.1", srv.getsockname()[1], max_retries=0, retry_delay=0)
        with pytest.raises(BoofuzzTargetConnectionFailedError) as ei:
            conn.open()
        assert isinstance(ei.value, ConnectionError)
        assert ei.value.__cause__ is not None
    finally:
        srv.close()
        for c in held:
            c.close()
