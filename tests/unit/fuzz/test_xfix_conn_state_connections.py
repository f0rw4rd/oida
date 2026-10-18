"""Connection identity, raw-mode last_recv and IEC104 N(S)/N(R) on the wire."""

from unittest.mock import MagicMock, patch

from boofuzz.connections import TCPSocketConnection

from oida.fuzz.core.connections.scapy import ScapyRawConnection
from oida.fuzz.core.connections.tcp import IEC104SocketConnection, ResilientTCPConnection
from oida.fuzz.protocols.iec104 import IEC104Fuzzer


def _i_frame(ns=0, nr=0, asdu=b"\x01\x01\x06\x00\x01\x00\x01\x00\x00\x01"):
    return (
        bytes([0x68, 4 + len(asdu)])
        + (ns << 1).to_bytes(2, "little")
        + (nr << 1).to_bytes(2, "little")
        + asdu
    )


U_FRAME = b"\x68\x04\x43\x00\x00\x00"  # TESTFR_ACT


def _ns(frame):
    return (frame[2] | frame[3] << 8) >> 1


def _nr(frame):
    return (frame[4] | frame[5] << 8) >> 1


def _iec_conn():
    return IEC104SocketConnection("127.0.0.1", 2404)


def _sent_through(conn, *payloads):
    """Run payloads through IEC104SocketConnection.send; return what hit the wire."""
    wire = []
    with patch.object(
        ResilientTCPConnection, "send", side_effect=lambda d: wire.append(bytes(d)) or len(d)
    ):
        for p in payloads:
            conn.send(p)
    return wire


class TestConnectionGeneration:
    def test_every_open_bumps_connection_id(self):
        conn = ResilientTCPConnection("127.0.0.1", 9)
        with patch.object(TCPSocketConnection, "open"):
            before = conn._connection_id
            conn.open()
            first = conn._connection_id
            conn.open()  # what _reconnect() does
            second = conn._connection_id
        assert before < first < second
        assert conn._connection_generation == second

    def test_reconnect_changes_identity(self):
        conn = ResilientTCPConnection("127.0.0.1", 9)
        with patch.object(TCPSocketConnection, "open"):
            conn.open()
            ident = conn._connection_id
            assert conn._reconnect(operation="send") is True
        assert conn._connection_id != ident


class TestScapyRawLastRecv:
    def test_recv_sets_last_recv_and_open_bumps_id(self):
        conn = ScapyRawConnection("127.0.0.1", 80)
        conn._init_scapy = MagicMock()
        conn.last_recv = b"stale"
        conn.open()
        first = conn._connection_id
        assert conn.last_recv == b""  # stale response from a prior session is dropped
        conn.last_recv = b"stale"
        assert conn.recv() == b""
        assert conn.last_recv == b""  # never re-parses the previous case's reply
        conn.close()
        conn.open()
        assert conn._connection_id > first


class TestIEC104SequenceOnWire:
    def test_ns_advances_per_i_frame_and_nr_tracks_peer(self):
        conn = _iec_conn()
        wire = _sent_through(conn, _i_frame(), _i_frame())
        assert [_ns(w) for w in wire] == [0, 1]
        assert [_nr(w) for w in wire] == [0, 0]

        peer = _i_frame(0, 0) + _i_frame(1, 2)
        with patch.object(ResilientTCPConnection, "recv", return_value=peer):
            conn.recv(1024)
        wire = _sent_through(conn, _i_frame())
        assert _nr(wire[0]) == 2  # two peer I-frames acknowledged
        assert _ns(wire[0]) == 2

    def test_u_frames_untouched(self):
        conn = _iec_conn()
        wire = _sent_through(conn, U_FRAME, _i_frame())
        assert wire[0] == U_FRAME
        assert _ns(wire[1]) == 0  # the U-frame did not consume N(S)

    def test_reopen_resets_counters(self):
        conn = _iec_conn()
        _sent_through(conn, _i_frame(), _i_frame())
        with (
            patch.object(ResilientTCPConnection, "open"),
            patch.object(IEC104SocketConnection, "_perform_startdt_handshake"),
        ):
            conn.open()
        wire = _sent_through(conn, _i_frame())
        assert _ns(wire[0]) == 0

    def test_fuzzed_sequence_values_are_kept_when_rewrite_off(self):
        conn = _iec_conn()
        conn.sequence_rewrite = False
        frame = _i_frame(0x7FFF, 0x7FFF)
        assert _sent_through(conn, frame) == [frame]

    def test_ns_wraps_at_15_bits(self):
        conn = _iec_conn()
        conn._send_seq = 0x7FFF
        wire = _sent_through(conn, _i_frame(), _i_frame())
        assert [_ns(w) for w in wire] == [0x7FFF, 0]


class TestIEC104FuzzerSignalsSequenceFuzzing:
    def test_attack_request_and_seq_mutants_disable_rewrite(self):
        f = object.__new__(IEC104Fuzzer)

        def session(node_name, mutant_name=None):
            s = MagicMock()
            s.fuzz_node.name = node_name
            if mutant_name is None:
                s.fuzz_node.mutant = None
            else:
                s.fuzz_node.mutant.name = mutant_name
            return s

        assert f._request_fuzzes_sequence(session("ATTACK_InvalidSeqNum"))
        assert f._request_fuzzes_sequence(session("C_SC_NA_1", "send_seq"))
        assert f._request_fuzzes_sequence(session("C_SC_NA_1", "recv_seq"))
        assert not f._request_fuzzes_sequence(session("C_SC_NA_1", "ioa"))
        assert not f._request_fuzzes_sequence(session("C_SC_NA_1"))
