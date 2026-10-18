"""Probe evidence reported by the SNMP and Ping monitors."""

import socket
import threading

from oida.fuzz.monitors.network import PingMonitor, SNMPHealthMonitor


def _closed_udp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class _Runner:
    def __init__(self, rc):
        self.rc = rc

    def run(self, *a, **k):
        class R:
            returncode = self.rc

        return R()


def test_snmp_refused_port_is_dead():
    m = SNMPHealthMonitor(host="127.0.0.1", port=_closed_udp_port(), timeout=1)
    assert m._check_alive_once() is False
    assert m._probe_verdict == "dead"


def test_snmp_reply_is_alive():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    srv.settimeout(2)
    port = srv.getsockname()[1]

    def answer():
        data, addr = srv.recvfrom(2048)
        # minimal valid SNMP GetResponse echoing request-id 1
        srv.sendto(bytes.fromhex("301002010104067075626c6963a203020101"), addr)

    t = threading.Thread(target=answer)
    t.start()
    try:
        m = SNMPHealthMonitor(host="127.0.0.1", port=port, timeout=1)
        m._set_probe_evidence("refused")  # stale evidence from an earlier probe
        assert m._check_alive_once() is True
        assert m._probe_verdict == "alive"
    finally:
        t.join()
        srv.close()


def test_snmp_silent_timeout_clears_stale_dead_evidence():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    try:
        m = SNMPHealthMonitor(host="127.0.0.1", port=srv.getsockname()[1], timeout=0.2)
        m._set_probe_evidence("refused")
        assert m._check_alive_once() is False
        assert m._probe_verdict == "unresponsive"
    finally:
        srv.close()


def test_ping_success_is_alive():
    m = PingMonitor(host="127.0.0.1", command_runner=_Runner(0))
    m._set_probe_evidence("refused")
    assert m._check_alive_once() is True
    assert m._probe_verdict == "alive"


def test_ping_failure_clears_stale_evidence_and_is_unresponsive():
    m = PingMonitor(host="127.0.0.1", command_runner=_Runner(1))
    m._set_probe_evidence("ok")
    assert m._check_alive_once() is False
    assert m._probe_verdict == "unresponsive"
