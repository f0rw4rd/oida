"""Regression tests for review findings in fuzz/protocols/hl7.py."""

import socket
import threading
from types import SimpleNamespace

from oida.fuzz.protocols.hl7 import HL7Fuzzer


def _gate(caps, enumerate_=True):
    f = SimpleNamespace(
        user_message_types=None,
        use_capability_detection=True,
        config=SimpleNamespace(enumerate=enumerate_),
        capabilities=caps,
    )
    return lambda t: HL7Fuzzer.is_message_type_supported(f, t)


def test_unprobed_write_types_not_skipped():
    # The probe only asks ACK/QRY/QBP; ADT/ORU/ORM were never asked.
    ok = _gate({"message_types": {"ACK", "QRY", "QBP"}, "rejected_types": set()})
    assert ok("ADT") and ok("ORU") and ok("ORM") and ok("QRY")


def test_rejected_probed_type_still_skipped():
    ok = _gate({"message_types": {"ACK"}, "rejected_types": {"QRY"}})
    assert not ok("QRY")
    assert ok("ADT")


def _serve(sock, seen):
    conn, _ = sock.accept()
    data = b""
    while b"\x1c\r" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    seen.append(data)
    # Healthy listener: silent on ACK (an ACK is never acknowledged), ACKs the rest.
    if b"|ACK|" not in data:
        conn.sendall(b"\x0bMSH|^~\\&|S|S|M|M|2025||ACK|1|P|2.5\rMSA|AA|1|\r\x1c\r")
    conn.close()


def test_monitor_probe_is_not_an_ack_and_healthy_server_reads_alive():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    seen = []
    t = threading.Thread(target=_serve, args=(srv, seen), daemon=True)
    t.start()
    fake = SimpleNamespace(
        config=SimpleNamespace(target_ip="127.0.0.1", target_port=srv.getsockname()[1])
    )
    (mon,) = HL7Fuzzer.setup_custom_monitors(fake)
    mon.timeout = 2.0
    try:
        assert mon._check_alive_once() is True
    finally:
        t.join(3)
        srv.close()
    assert b"|ACK|" not in seen[0]
