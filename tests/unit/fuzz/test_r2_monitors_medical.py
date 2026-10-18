"""Round-2 regression: the registry 'hl7' monitor must probe with a QRY."""

import socket
import threading

from oida.fuzz.monitors.registry import create_monitor

REPLY = b"\x0bMSH|^~\\&|S|S|M|M|1||ACK|1|P|2.5\rMSA|AA|1|\r\x1c\r"


def _conformant_server():
    """Answers queries; stays silent (closes) on an ACK, as HL7 requires."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            data = c.recv(4096)
            if b"|ACK|" not in data:
                c.sendall(REPLY)
            c.close()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def test_registry_hl7_monitor_alive_on_conformant_listener():
    srv = _conformant_server()
    try:
        mon = create_monitor("hl7", "127.0.0.1", srv.getsockname()[1])
        assert [mon._check_alive_once() for _ in range(2)] == [True, True]
    finally:
        srv.close()


def test_probe_is_not_an_ack():
    mon = create_monitor("hl7", "127.0.0.1", 1)
    probe = mon._create_hl7_ack()
    assert b"||QRY^A19|" in probe
    assert b"||ACK|" not in probe
