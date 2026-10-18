"""Zero-delivery detection for raw transports.

Regression: the raw-Ethernet fuzzers handed full L2 frames to an
IPPROTO_RAW/IP_HDRINCL socket. Every send failed with EINVAL, each failure was
mapped to a per-case abort that boofuzz skips, and the session ended as a
clean, crash-free run that had put nothing on the wire. The connection now
counts sends and send errors, and the session manager fails loudly when cases
ran but none were delivered. Only the kernel socket constructor is faked.
"""

import errno
import socket
from unittest.mock import MagicMock

import pytest
from boofuzz import exception as boofuzz_exception

from oida.fuzz.core.connections.raw_socket import RawSocketConnection
from tests.unit.fuzz.test_reply_policy_wiring import _FakeLog

pytestmark = pytest.mark.core

FRAME = bytes.fromhex("010ccd010001001122334455") + bytes.fromhex("88b8") + b"\x00" * 24


class _RecordingLog(_FakeLog):
    def __init__(self):
        self.failures = []

    def fail(self, msg, *a, **k):
        self.failures.append(msg)


@pytest.fixture
def fake_sock(monkeypatch):
    monkeypatch.setattr(socket, "AF_PACKET", 17, raising=False)
    sock = MagicMock()
    monkeypatch.setattr(socket, "socket", MagicMock(return_value=sock))
    return sock


def _open(proto="l2"):
    conn = RawSocketConnection("192.168.1.10", 0, interface="eth0", protocol=proto)
    conn.open()
    return conn


def test_failed_send_counts_error_not_sent(fake_sock):
    fake_sock.sendto.side_effect = OSError(errno.EINVAL, "Invalid argument")
    conn = _open("raw")
    with pytest.raises(boofuzz_exception.BoofuzzTargetConnectionAborted):
        conn.send(FRAME)
    assert conn.effectiveness["sent"] == 0
    assert conn.effectiveness["send_errors"] == 1
    assert "Invalid argument" in conn.last_send_error


def test_successful_send_counts_sent_and_bytes(fake_sock):
    fake_sock.send.return_value = len(FRAME)
    conn = _open()
    assert conn.send(FRAME) == len(FRAME)
    assert conn.effectiveness["sent"] == 1
    assert conn.effectiveness["bytes_sent"] == len(FRAME)
    assert conn.effectiveness["send_errors"] == 0


def test_reply_counted(fake_sock):
    fake_sock.recvfrom.return_value = (b"\x01\x02\x03", ("eth0", 0))
    conn = _open()
    assert conn.recv() == b"\x01\x02\x03"
    assert conn.effectiveness["replies"] == 1
    assert conn.effectiveness["bytes_recv"] == 3


def _manager(tmp_path, conn):
    from oida.fuzz.core.config import FuzzerConfig
    from oida.fuzz.core.session.manager import TestCaseManager

    class _F:
        pass

    f = _F()
    f.config = FuzzerConfig(
        target_ip="127.0.0.1", target_port=1, session_filename=str(tmp_path / "s")
    )
    f.log = _FakeLog()
    f._session = type("S", (), {"targets": [type("T", (), {"_target_connection": conn})()]})()
    mgr = TestCaseManager(f)
    mgr._log = _RecordingLog()
    return mgr


def test_session_fails_loudly_when_every_send_failed(tmp_path, fake_sock):
    fake_sock.sendto.side_effect = OSError(errno.EINVAL, "Invalid argument")
    conn = _open("raw")
    for _ in range(3):
        with pytest.raises(boofuzz_exception.BoofuzzTargetConnectionAborted):
            conn.send(FRAME)
    mgr = _manager(tmp_path, conn)
    assert mgr._report_zero_delivery(3) is True
    assert len(mgr._log.failures) == 1
    msg = mgr._log.failures[0]
    assert "No test case reached the target" in msg
    assert "3 sends failed" in msg
    assert "Invalid argument" in msg


def test_session_silent_when_some_sends_succeeded(tmp_path, fake_sock):
    fake_sock.send.side_effect = [OSError(errno.EMSGSIZE, "Message too long"), len(FRAME)]
    conn = _open()
    with pytest.raises(boofuzz_exception.BoofuzzTargetConnectionAborted):
        conn.send(FRAME)
    conn.send(FRAME)
    mgr = _manager(tmp_path, conn)
    assert mgr._report_zero_delivery(2) is False
    assert mgr._log.failures == []


def test_session_silent_for_connections_without_send_error_counter(tmp_path):
    from oida.fuzz.core.connections.tcp import ResilientTCPConnection

    conn = ResilientTCPConnection("127.0.0.1", 1)
    mgr = _manager(tmp_path, conn)
    assert mgr._report_zero_delivery(5) is False


def test_final_save_reports_zero_delivery(tmp_path, fake_sock):
    """The check is wired into the end-of-session save, not only callable."""
    fake_sock.sendto.side_effect = OSError(errno.EINVAL, "Invalid argument")
    conn = _open("raw")
    with pytest.raises(boofuzz_exception.BoofuzzTargetConnectionAborted):
        conn.send(FRAME)
    mgr = _manager(tmp_path, conn)
    mgr.get_progress = lambda: {
        "current_case": 1,
        "total_processed": 1,
        "actual_sends": 1,
        "crash_count": 0,
    }
    mgr.save_session_progress(final=True)
    assert any("No test case reached the target" in m for m in mgr._log.failures)
