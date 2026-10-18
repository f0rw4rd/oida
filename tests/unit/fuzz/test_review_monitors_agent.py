"""Regression tests for AgentMonitor crash masking and probe evidence."""

import socketserver
import threading

import pytest

from oida.fuzz.monitors.agent import AgentMonitor
from oida.fuzz.monitors.base import CrashTracker


@pytest.fixture
def latching_agent():
    """Fake agent whose CRASH command clears the crash latch (like the real one)."""
    latch = {"state": "crash"}

    class H(socketserver.StreamRequestHandler):
        def handle(self):
            for raw in self.rfile:
                c = raw.decode().split()[0]
                if c == "HELLO":
                    r = "OK version=1 instance=1 state=up"
                elif c == "STATUS":
                    r = f"OK state={latch['state']} signal=11 test=5"
                else:
                    latch["state"] = "up"
                    r = "OK kind=signal signal=11 test=5 dump=-"
                self.wfile.write((r + "\n").encode())

    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), H)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], latch
    srv.shutdown()
    srv.server_close()


def test_acked_crash_is_not_masked_by_retry(latching_agent):
    port, _ = latching_agent
    ct = CrashTracker("t")
    mon = AgentMonitor(
        "127.0.0.1",
        port,
        retry_count=2,
        failure_threshold=1,
        check_interval=1,
        crash_tracker=ct,
    )
    mon.recovery_backoff_base = 0
    mon.test_case_count = 1
    mon.post_send()
    assert ct.crash_count == 1


def test_agent_down_is_dead_evidence(latching_agent):
    port, latch = latching_agent
    latch["state"] = "down"
    mon = AgentMonitor("127.0.0.1", port, retry_count=1)
    assert mon._check_alive_once(None) is False
    assert mon._probe_verdict == "dead"


def test_refused_control_port_is_dead_evidence():
    mon = AgentMonitor("127.0.0.1", 1, timeout=0.3, retry_count=1)
    assert mon._check_alive_once(None) is False
    assert mon._probe_verdict == "dead"
