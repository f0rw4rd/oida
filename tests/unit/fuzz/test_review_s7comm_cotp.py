"""S7CommFuzzer must complete the COTP CR/CC handshake before any DT TPDU.

ISO-on-TCP servers (snap7, real S7-300/1200) drop a COTP DT that arrives on a
fresh TCP connection ("Expected COTP CR"). The fuzz connection performs the
CR/CC handshake inside open(), mirroring IEC104's STARTDT.
"""

import socket
import threading

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections.tcp import RealConnectionFactory
from oida.fuzz.protocols.s7comm import S7CommFuzzer

pytestmark = pytest.mark.core

COTP_CC = bytes.fromhex("030000120dd00001000100c0010ac1020100")
REPLY_MARK = b"\x03\x00\x00\x07\x02\xf0\x80"  # stand-in for an S7 answer to a DT


def _recv_tpkt(conn):
    hdr = b""
    while len(hdr) < 4:
        chunk = conn.recv(4 - len(hdr))
        if not chunk:
            return None
        hdr += chunk
    total = (hdr[2] << 8) | hdr[3]
    body = b""
    while len(body) < total - 4:
        chunk = conn.recv(total - 4 - len(body))
        if not chunk:
            return None
        body += chunk
    return hdr + body


class CotpServer:
    """Accepts connections; answers a COTP CR with CC, then a DT with REPLY_MARK.

    A DT without a preceding CR closes the connection (as snap7 does).
    ``send_cc=False`` models a peer that never confirms.
    """

    def __init__(self, send_cc=True):
        self.send_cc = send_cc
        self.first_pdus = []  # first TPDU type byte of each connection
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(10)
        self.port = self.srv.getsockname()[1]
        self.stop = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self.stop:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        c.settimeout(3)
        try:
            established = False
            while True:
                pdu = _recv_tpkt(c)
                if pdu is None:
                    return
                assert pdu[:2] == b"\x03\x00"
                if not established:
                    self.first_pdus.append(pdu[5])
                if pdu[5] == 0xE0 and self.send_cc:
                    established = True
                    c.sendall(COTP_CC)
                elif pdu[5] == 0xF0 and established:
                    c.sendall(REPLY_MARK)
                elif pdu[5] == 0xF0:
                    return  # DT before CR: drop
        except (OSError, socket.timeout):
            pass
        finally:
            c.close()

    def close(self):
        self.stop = True
        self.srv.close()


def _render(fuzzer, name):
    for node in fuzzer.session.nodes.values():
        if node.name == name:
            return node.render()
    raise AssertionError(name)


def _cfg(port, **kw):
    cfg = FuzzerConfig(
        target_ip="127.0.0.1", target_port=port, protocol_type=ProtocolType.TCP, enumerate=False
    )
    cfg.log_session = False
    cfg.console_output = False
    cfg.skip_pre_send_checks = True
    cfg.web_interface = False
    cfg.recv_timeout = 1.0
    for k, v in kw.items():
        setattr(cfg, k, v)
    return cfg


@pytest.fixture
def server():
    s = CotpServer()
    yield s
    s.close()


def test_fuzzer_uses_s7comm_protocol_type(server):
    f = S7CommFuzzer(_cfg(server.port), RealConnectionFactory())
    assert f.config.protocol_type == ProtocolType.S7COMM


def test_open_sends_cr_and_baseline_gets_reply(server):
    """Real connection: CR sent on open(), then the baseline DT is answered."""
    f = S7CommFuzzer(_cfg(server.port), RealConnectionFactory())
    conn = f._create_socket()
    conn.open()
    try:
        assert server.first_pdus[0] == 0xE0, "first TPDU on the wire must be a COTP CR"
        assert conn.handshake_complete
        conn.send(_render(f, "S7Comm_Baseline"))
        assert conn.recv(64) == REPLY_MARK
    finally:
        conn.close()


def test_cr_resent_on_every_open(server):
    f = S7CommFuzzer(_cfg(server.port), RealConnectionFactory())
    conn = f._create_socket()
    for _ in range(2):
        conn.open()
        conn.close()
    assert server.first_pdus.count(0xE0) == 2


def test_open_fails_without_cc():
    from boofuzz import exception as bexc

    s = CotpServer(send_cc=False)
    try:
        f = S7CommFuzzer(
            _cfg(s.port, max_reconnect_attempts=1, reconnect_delay=0.01), RealConnectionFactory()
        )
        conn = f._create_socket()
        conn.handshake_timeout = 0.3
        with pytest.raises(bexc.BoofuzzTargetConnectionFailedError):
            conn.open()
        assert s.first_pdus.count(0xE0) == 2  # initial attempt + one retry
    finally:
        s.close()
