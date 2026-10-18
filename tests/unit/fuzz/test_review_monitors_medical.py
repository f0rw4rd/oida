"""Regression tests for HL7Monitor probe handling."""

import socket
import threading
import time

from oida.fuzz.monitors.medical import HL7Monitor

ACK = b"MSH|^~\\&|A|B|C|D|20240101||ACK|1|P|2.5\rMSA|AA|1|\r"


def _serve(reply: bytes, hold: float = 3.0):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def handle(c):
        c.settimeout(1)
        try:
            c.recv(4096)
            if reply:
                c.sendall(reply)
            time.sleep(hold)
        except OSError:
            pass
        finally:
            c.close()

    def run():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=run, daemon=True).start()
    return srv


def test_unframed_reply_kept_on_recv_timeout():
    srv = _serve(ACK)
    try:
        mon = HL7Monitor("127.0.0.1", srv.getsockname()[1], timeout=0.5)
        assert mon._send_message() == ACK
        assert mon._check_alive_once() is True
    finally:
        srv.close()


def test_crlf_ack_parses_and_stays_healthy():
    reply = HL7Monitor.MLLP_START + ACK.replace(b"\r", b"\r\n") + HL7Monitor.MLLP_END
    mon = HL7Monitor("127.0.0.1", 1, timeout=0.5)
    mon._send_message = lambda: reply
    assert mon._check_alive_once() is True
    assert mon._check_alive_once() is True


def test_non_ack_first_reply_does_not_poison_baseline():
    mon = HL7Monitor("127.0.0.1", 1, timeout=0.5)
    mon._send_message = lambda: HL7Monitor.MLLP_START + b"garbage\r" + HL7Monitor.MLLP_END
    assert mon._check_alive_once() is False
    assert mon.baseline_established is False
    mon._send_message = lambda: HL7Monitor.MLLP_START + ACK + HL7Monitor.MLLP_END
    assert mon._check_alive_once() is True
    assert mon.baseline_ack_code == "AA"
