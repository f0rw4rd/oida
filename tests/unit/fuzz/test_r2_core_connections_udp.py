"""Round-2 regression: stale datagrams must not be attributed to the next case."""

import socket
import time

from oida.fuzz.core.connections.udp import CountingUDPConnection


def test_late_reply_not_attributed_to_next_case():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    c = CountingUDPConnection("127.0.0.1", port, bind=("127.0.0.1", 0))
    c.reply_wait_cap = 0.05
    try:
        c.open()
        c.send(b"A")
        a, addr = srv.recvfrom(100)
        assert c.recv(100) == b""  # server too slow: timeout
        srv.sendto(b"late-" + a, addr)  # reply to A arrives after the cap
        time.sleep(0.1)
        c.send(b"B")
        assert c.recv(100) == b""  # nobody answered B
        eff = c.effectiveness
        assert eff["replies"] == 0
        assert eff["timeouts"] == 2
    finally:
        c.close()
        srv.close()
