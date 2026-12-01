"""Regression tests for review findings in oida.fuzz.protocols.mms."""

import socket
import threading

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections.tcp import RealConnectionFactory
from oida.fuzz.primitives.osi import wrap_in_tpkt_cotp
from oida.fuzz.protocols.mms import MMSFuzzer


def _recv_tpkt(conn):
    hdr = b""
    while len(hdr) < 4:
        chunk = conn.recv(4 - len(hdr))
        if not chunk:
            return b""
        hdr += chunk
    total = int.from_bytes(hdr[2:4], "big")
    body = b""
    while len(body) < total - 4:
        chunk = conn.recv(total - 4 - len(body))
        if not chunk:
            break
        body += chunk
    return hdr + body


class _CotpServer:
    """Strict class-0 COTP peer: records the TPDU type sequence per connection."""

    def __init__(self):
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(8)
        self.port = self.srv.getsockname()[1]
        self.sessions = []
        self.done = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            seq = []
            self.sessions.append(seq)
            conn.settimeout(3)
            try:
                while True:
                    pkt = _recv_tpkt(conn)
                    if not pkt:
                        break
                    kind = pkt[5]
                    seq.append(kind)
                    if kind == 0xE0:
                        conn.sendall(b"\x03\x00\x00\x0b\x06\xd0\x00\x01\x00\x01\x00")
                    elif kind == 0xF0 and pkt[7:8] == b"\x0d":
                        # session CONNECT (MMS Initiate): answer with ACCEPT + AARE
                        conn.sendall(bytes.fromhex("0300001002f0800e0605061301610230"))
                    elif kind == 0xF0:
                        self.done.set()
                        break
            except OSError:
                pass
            finally:
                conn.close()

    def close(self):
        self.srv.close()


@pytest.fixture
def cotp_server():
    s = _CotpServer()
    yield s
    s.close()


def _config(port, **options):
    cfg = FuzzerConfig(target_ip="127.0.0.1", target_port=port, protocol_type=ProtocolType.TCP)
    cfg.protocol_options.update(options)
    return cfg


def test_fuzz_connection_sends_cotp_cr_before_first_dt(cotp_server):
    fuzzer = MMSFuzzer(_config(cotp_server.port), connection_factory=RealConnectionFactory())
    conn = fuzzer._create_socket()
    conn.open()
    try:
        conn.send(wrap_in_tpkt_cotp(b"\x01\x02\x03"))
        assert cotp_server.done.wait(3)
    finally:
        conn.close()
    # CR, then the association Initiate (DT), then the fuzz payload (DT)
    assert cotp_server.sessions[0] == [0xE0, 0xF0, 0xF0]


def test_cotp_cr_not_sent_when_osi_stack_disabled(cotp_server):
    fuzzer = MMSFuzzer(
        _config(cotp_server.port, legacy_mode=True), connection_factory=RealConnectionFactory()
    )
    conn = fuzzer._create_socket()
    conn.open()
    try:
        conn.send(b"\x03\x00\x00\x08\x02\xf0\x80\x00")
        assert cotp_server.done.wait(3)
    finally:
        conn.close()
    assert cotp_server.sessions[0] == [0xF0]
