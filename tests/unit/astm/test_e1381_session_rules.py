"""ASTM E1381 low-level session rules, checked against a spec-enforcing peer.

The existing ASTM tests use sockets that ACK every byte, so state-machine
violations went unnoticed. Seen against conformant servers:
- enum_host_info ran identification (a full ENQ..EOT session) inside its
  own open transfer, then sent the L frame with no ENQ;
- after our EOT the peer bids for the line at once; bidding again
  immediately collided with it (contention) and the next transfer failed;
- after the peer interrupted with EOT, Q and L frames still went out with
  no ENQ.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from oida.protocols.astm.cli_runner import astm
from oida.protocols.astm.records import ACK, CR, ENQ, EOT, ETX, LF, NAK, STX, ASTMRecordBuilder

pytestmark = pytest.mark.core


def _checksum(body: bytes) -> bytes:
    return f"{sum(body) % 256:02X}".encode()


class _E1381Peer:
    """Fake receiver that enforces the E1381 link rules and records breaches.

    ``reply`` (list of record strings) is sent as the peer's own transmission
    right after the client's first EOT, the way LIS / analyzer servers
    answer. ``interrupt_first_frame`` makes the peer answer the first frame
    of the second transmission with EOT (receiver interrupt).
    """

    def __init__(self, reply=None, interrupt_second_transfer=False):
        self.violations = []
        self.state = "neutral"
        self.expected_fn = 1
        self.reply = list(reply or [])
        self.transfers = 0
        self.interrupt_second_transfer = interrupt_second_transfer
        self._out = b""
        self._buf = b""
        self.received_records = []

    # socket API -------------------------------------------------------
    def settimeout(self, t):
        pass

    def gettimeout(self):
        return 2.0

    def recv(self, n):
        if not self._out:
            raise TimeoutError()
        chunk, self._out = self._out[:n], self._out[n:]
        return chunk

    def sendall(self, data: bytes):
        self._buf += data
        while self._buf:
            if not self._consume():
                break

    # peer logic -------------------------------------------------------
    def _consume(self) -> bool:
        b = self._buf[:1]
        if b == STX:
            end = self._buf.find(CR + LF)
            if end == -1:
                return False
            frame, self._buf = self._buf[: end + 2], self._buf[end + 2 :]
            self._on_frame(frame)
            return True
        self._buf = self._buf[1:]
        if b == ENQ:
            self._on_enq()
        elif b == EOT:
            self._on_eot()
        elif b == ACK:
            self._on_ack()
        return True

    def _on_enq(self):
        if self.state == "receiving":
            self.violations.append("ENQ during an open transfer")
            self._out += NAK
        elif self.state == "bidding":
            # contention: the peer keeps its bid (client must yield)
            self._out += ENQ
        else:
            self.state = "receiving"
            self.expected_fn = 1
            self.transfers += 1
            self._out += ACK

    def _on_frame(self, frame: bytes):
        if self.state != "receiving":
            self.violations.append(f"frame without an acknowledged ENQ: {frame[:12]!r}")
            self._out += NAK
            return
        if self.interrupt_second_transfer and self.transfers == 2:
            self._out += EOT
            self.state = "neutral"
            return
        fn = int(frame[1:2])
        body_end = frame.find(ETX)
        body = frame[1 : body_end + 1]
        if fn != self.expected_fn % 8 or frame[body_end + 1 : body_end + 3] != _checksum(body):
            self.violations.append(f"bad frame number/checksum: {frame[:12]!r}")
            self._out += NAK
            return
        self.expected_fn += 1
        self.received_records.append(frame[2 : body_end - 1].decode())
        self._out += ACK

    def _on_eot(self):
        if self.state == "receiving":
            self.state = "neutral"
            if self.reply:
                # take the line to answer, as real servers do
                self.state = "bidding"
                self._out += ENQ
        elif self.state == "bidding":
            pass
        else:
            self.violations.append("EOT outside a transfer")

    def _on_ack(self):
        if self.state == "bidding":
            for i, record in enumerate(self.reply, start=1):
                body = f"{i % 8}{record}".encode() + CR + ETX
                self._out += STX + body + _checksum(body) + CR + LF
            self._out += EOT
            self.reply = []
            self.state = "neutral"


def _runner(peer):
    r = astm.__new__(astm)
    r.args = SimpleNamespace(
        timeout=2, sender_name="OIDA", sender_id="", receiver_name="", receiver_id=""
    )
    r.logger = MagicMock()
    r.results = {"success": None, "error": None, "data": {}}
    r.record_builder = ASTMRecordBuilder()
    r.conn = peer
    r._astm_response_seen = False
    r.frame_number = 1
    return r


ANALYZER_REPLY = ["H|\\^&|||ANALYZER^MODEL^1.0|||||||P|1", "L|1|N"]


def test_header_exchange_never_nests_a_session():
    peer = _E1381Peer(reply=ANALYZER_REPLY)
    _runner(peer).enum_host_info()
    assert peer.violations == []
    # first transfer: our H and L; identification ran as its own transfer
    assert peer.received_records[0].startswith("H|")
    assert peer.received_records[1].startswith("L|")
    assert peer.transfers >= 2


def test_peer_turn_after_eot_is_taken_not_collided_with():
    peer = _E1381Peer(reply=ANALYZER_REPLY)
    r = _runner(peer)
    r.enum_host_info()
    assert peer.violations == []
    assert peer.reply == []  # the peer's message was received
    assert r._astm_response_seen is True


def test_no_frames_after_the_peer_ends_the_transfer():
    peer = _E1381Peer(interrupt_second_transfer=True)
    r = _runner(peer)
    assert r._send_enq()
    assert r._send_frame("H|\\^&|||OIDA")
    assert r._send_eot()
    assert r._send_enq()  # second transfer; the peer will interrupt
    assert r._send_frame("H|\\^&|||OIDA") is False
    assert r._send_frame("Q|1|*") is False  # must not hit the wire
    r._send_eot()
    assert peer.violations == []
