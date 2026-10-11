"""FINSScanner unit tests - framing, parsing, areas, no network.

A threaded mock PLC (the same logic as docker/mocks/services/fins) runs
on loopback ephemeral ports so the real socket code executes for both
transports.
"""

import socket
import struct
import threading

import pytest

from oida.protocols.fins import scanner as scanner_mod
from oida.protocols.fins.scanner import (
    FinsEndCodeError,
    FinsError,
    FinsFramingError,
    FinsTimeoutError,
    FINSScanner,
    make_fins_frame,
    parse_fins_response,
    resolve_area,
)


# ---------------------------------------------------------------------------
# Mock PLC (mirrors docker/mocks/services/fins/mock/fins_plc.py)
# ---------------------------------------------------------------------------
BIT_TO_WORD = {0x30: 0xB0, 0x31: 0xB1, 0x32: 0xB2, 0x33: 0xB3, 0x02: 0x82}
WORDS = {
    (0x82, 100): 10,
    (0x82, 101): 20,
    (0x82, 102): 30,
    (0xB0, 0): 0x0005,
}


def _handle_frame(frame: bytes) -> bytes:
    if len(frame) < 12:
        return b""
    _icf, _rsv, gct = frame[0], frame[1], frame[2]
    dna, da1, da2, sna, sa1, sa2, sid = frame[3:10]
    mrc, src = frame[10], frame[11]
    body = frame[12:]
    header = bytes((0xC0, 0x00, gct, sna, sa1, sa2, dna, da1, da2, sid))
    end = b"\x00\x00"
    payload = b""
    if (mrc, src) == (0x01, 0x01):
        area, addr, bit, count = struct.unpack(">BHBH", body[:6])
        if area in BIT_TO_WORD:
            word_code = BIT_TO_WORD[area]
            payload = bytes(
                (WORDS.get((word_code, addr), 0) >> (bit + i)) & 1 for i in range(count)
            )
        else:
            payload = b"".join(
                struct.pack(">H", WORDS.get((area, addr + i), 0)) for i in range(count)
            )
    elif (mrc, src) == (0x05, 0x01):
        payload = b"CJ2M-CPU31".ljust(20, b"\x00") + b"04.10".ljust(20, b"\x00")
    elif (mrc, src) == (0x06, 0x01):
        payload = struct.pack(">BBHH", 0x01, 0x04, 0, 0)
    else:
        end = b"\x04\x01"
    return header + bytes((mrc, src)) + end + payload


class MockFinsUdp:
    def __init__(self, handler=_handle_frame):
        self.handler = handler
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            resp = self.handler(data)
            if resp:
                self.sock.sendto(resp, addr)

    def close(self):
        self._stop.set()
        self.sock.close()


class MockFinsTcp:
    def __init__(self, handler=_handle_frame, reject_handshake=False):
        self.handler = handler
        self.reject = reject_handshake
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        try:
            conn, _ = self.sock.accept()
        except OSError:
            return
        with conn:
            conn.settimeout(5)
            try:
                while True:
                    hdr = self._recv_exactly(conn, 16)
                    _magic, length, command, _err = struct.unpack(">4sIII", hdr)
                    body = self._recv_exactly(conn, length - 8)
                    if command == 0:
                        if self.reject:
                            conn.sendall(struct.pack(">4sIII", b"FINS", 8, 3, 0x25))
                            return
                        reply = struct.pack(">4sIII", b"FINS", 16, 1, 0)
                        conn.sendall(reply + struct.pack(">II", 42, 1))
                    elif command == 2:
                        resp = self.handler(body)
                        reply = struct.pack(">4sIII", b"FINS", 8 + len(resp), 2, 0)
                        conn.sendall(reply + resp)
            except (OSError, ConnectionError, struct.error):
                return

    @staticmethod
    def _recv_exactly(conn, n):
        chunks = b""
        while len(chunks) < n:
            chunk = conn.recv(n - len(chunks))
            if not chunk:
                raise ConnectionError("closed")
            chunks += chunk
        return chunks

    def close(self):
        self.sock.close()


def _udp_scanner(server=None, transport="udp", timeout=3):
    server = server or MockFinsUdp()
    s = FINSScanner({"rhost": "127.0.0.1"})
    s.configure("127.0.0.1", server.port, timeout, transport)
    return s, server


# ---------------------------------------------------------------------------
# Pure framing
# ---------------------------------------------------------------------------
class TestFraming:
    def test_frame_layout(self):
        frame = make_fins_frame(7, b"\x01\x01\x82\x00\x64\x00\x00\x02", da1=10, sa1=1)
        assert frame[0] == 0x80  # ICF: command, response required
        assert frame[2] == 0x02  # GCT
        assert frame[4] == 10 and frame[7] == 1 and frame[9] == 7  # DA1/SA1/SID
        assert frame[10:12] == b"\x01\x01"

    def test_udp_source_node_is_local_octet(self, monkeypatch):
        # FINS/UDP auto-addressing: SA1 is the scanner's own node, the last
        # octet of the local IP that routes to the PLC (not a fixed 1, which
        # sends the reply to x.x.x.1 on PLCs with a static node table).
        monkeypatch.setattr(
            scanner_mod, "get_local_ip", lambda host, fallback="": ("10.0.0.42", None)
        )
        s = FINSScanner({"rhost": "10.0.0.9"})
        s.configure("10.0.0.9", 9600, 3, "udp")
        assert (s._da1, s._sa1) == (9, 42)

    def test_udp_source_node_falls_back_to_1(self, monkeypatch):
        monkeypatch.setattr(
            scanner_mod, "get_local_ip", lambda host, fallback="": (fallback, OSError("no route"))
        )
        s = FINSScanner({"rhost": "10.0.0.9"})
        s.configure("10.0.0.9", 9600, 3, "udp")
        assert s._sa1 == 1

    def test_udp_source_node_on_the_wire(self, monkeypatch):
        monkeypatch.setattr(
            scanner_mod, "get_local_ip", lambda host, fallback="": ("10.0.0.42", None)
        )
        s = FINSScanner({"rhost": "10.0.0.9"})
        s.configure("10.0.0.9", 9600, 3, "udp")
        frame = make_fins_frame(1, b"\x05\x01", da1=s._da1, sa1=s._sa1)
        assert frame[7] == 42

    def test_response_roundtrip(self):
        response = bytes((0xC0, 0, 2, 0, 1, 0, 0, 10, 0, 7)) + b"\x01\x01\x00\x00" + b"\x12\x34"
        assert (
            parse_fins_response(response, expect_sid=7, expect_mrc=1, expect_src=1) == b"\x12\x34"
        )

    def test_short_frame_rejected(self):
        with pytest.raises(FinsFramingError, match="too short"):
            parse_fins_response(b"\xc0\x00", expect_sid=1, expect_mrc=1, expect_src=1)

    def test_non_response_rejected(self):
        cmd = make_fins_frame(1, b"\x01\x01\x82\x00\x64\x00\x00\x02")
        with pytest.raises(FinsFramingError, match="not a response"):
            parse_fins_response(cmd, expect_sid=1, expect_mrc=1, expect_src=1)

    def test_sid_mismatch_rejected(self):
        response = bytes((0xC0, 0, 2, 0, 1, 0, 0, 10, 0, 99)) + b"\x01\x01\x00\x00"
        with pytest.raises(FinsFramingError, match="SID mismatch"):
            parse_fins_response(response, expect_sid=7, expect_mrc=1, expect_src=1)

    def test_command_echo_mismatch_rejected(self):
        response = bytes((0xC0, 0, 2, 0, 1, 0, 0, 10, 0, 7)) + b"\x05\x01\x00\x00"
        with pytest.raises(FinsFramingError, match="echo mismatch"):
            parse_fins_response(response, expect_sid=7, expect_mrc=1, expect_src=1)

    def test_end_code_raises_with_meaning(self):
        response = bytes((0xC0, 0, 2, 0, 1, 0, 0, 10, 0, 7)) + b"\x01\x01\x11\x03"
        with pytest.raises(FinsEndCodeError, match="address range error") as ei:
            parse_fins_response(response, expect_sid=7, expect_mrc=1, expect_src=1)
        assert ei.value.end_code == 0x1103

    def test_flag_bits_stripped_from_end_code(self):
        flagged = bytes((0xC0, 0, 2, 0, 1, 0, 0, 10, 0, 7)) + b"\x01\x01\x91\x43"
        with pytest.raises(FinsEndCodeError) as ei:
            parse_fins_response(flagged, expect_sid=7, expect_mrc=1, expect_src=1)
        assert ei.value.end_code == 0x1103


class TestAreas:
    def test_word_and_bit_codes(self):
        assert resolve_area("DM")["word"] == 0x82
        assert resolve_area("dm")["bit"] == 0x02
        assert resolve_area("CIO")["word"] == 0xB0
        assert resolve_area("W")["word"] == 0xB1
        assert resolve_area("H")["word"] == 0xB2
        assert resolve_area("A")["word"] == 0xB3
        assert resolve_area("EM")["word"] == 0x98

    def test_unknown_area_rejected(self):
        with pytest.raises(ValueError, match="Unknown FINS memory area"):
            resolve_area("ZZ")

    def test_em_bit_access_rejected(self):
        with pytest.raises(ValueError, match="no bit-access code"):
            resolve_area("EM", bit_access=True)

    def test_last_octet_node(self):
        from oida.protocols.fins.scanner import _last_ip_octet

        assert _last_ip_octet("10.0.0.9") == 9
        assert _last_ip_octet("10.0.0.255") == 0
        assert _last_ip_octet("plc.local") == 0


# ---------------------------------------------------------------------------
# Live socket round-trips against the mock
# ---------------------------------------------------------------------------
class TestUdpRoundtrip:
    def test_controller_data(self):
        s, server = _udp_scanner()
        try:
            s.connect()
            assert s.controller_data() == {"model": "CJ2M-CPU31", "version": "04.10"}
        finally:
            server.close()
            s.close()

    def test_controller_status(self):
        s, server = _udp_scanner()
        try:
            s.connect()
            status = s.controller_status()
            assert status["status"] == "run"
            assert status["mode"] == "RUN"
            assert status["fatal_error_data"] == 0
        finally:
            server.close()
            s.close()

    def test_read_words(self):
        s, server = _udp_scanner()
        try:
            s.connect()
            assert s.read_words(0x82, 100, 3) == [10, 20, 30]
        finally:
            server.close()
            s.close()

    def test_read_bits(self):
        s, server = _udp_scanner()
        try:
            s.connect()
            assert s.read_bits(0x30, 0, 0, 3) == [True, False, True]  # CIO0=0x0005
        finally:
            server.close()
            s.close()

    def test_read_caps(self):
        s, server = _udp_scanner()
        try:
            s.connect()
            assert s.read_words(0x82, 100, 99999)[0] == 10
            assert len(s.read_words(0x82, 100, 99999)) == scanner_mod.MAX_WORDS
            assert len(s.read_bits(0x30, 0, 0, 99999)) == scanner_mod.MAX_BITS
        finally:
            server.close()
            s.close()

    def test_undefined_command_end_code(self):
        s, server = _udp_scanner()
        try:
            s.connect()
            with pytest.raises(FinsEndCodeError, match="undefined command"):
                s.execute(b"\x0b\x01")
        finally:
            server.close()
            s.close()

    def test_silent_udp_times_out(self):
        # Bind a UDP socket that never answers: the client must raise
        # FinsTimeoutError, not hang.
        deaf = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        deaf.bind(("127.0.0.1", 0))
        port = deaf.getsockname()[1]
        s = FINSScanner({"rhost": "127.0.0.1"})
        s.configure("127.0.0.1", port, 0.5, "udp")
        try:
            s.connect()
            with pytest.raises(FinsTimeoutError, match="no FINS answer"):
                s.read_words(0x82, 100, 1)
        finally:
            deaf.close()
            s.close()

    def test_garbage_datagram_is_framing_error(self):
        def garbage(_frame):
            return b"n" * 36  # long enough to parse, wrong everywhere

        server = MockFinsUdp(handler=garbage)
        s = FINSScanner({"rhost": "127.0.0.1"})
        s.configure("127.0.0.1", server.port, 3, "udp")
        try:
            s.connect()
            # Any framing rejection is correct here; which check trips depends
            # on the exact bytes. The contract: no timeout, no hang, no crash.
            with pytest.raises(FinsFramingError):
                s.controller_data()
        finally:
            server.close()
            s.close()

    def test_spoofed_source_datagram_is_rejected(self):
        # FINS/UDP is unauthenticated and the SID is guessable (1, 2, 3...),
        # so a valid-looking frame from a DIFFERENT source address must be
        # rejected - otherwise an off-path forger decides what the scan
        # reports about the target.
        class _RedirectingServer(MockFinsUdp):
            def _serve(self):
                while not self._stop.is_set():
                    try:
                        frame, addr = self.sock.recvfrom(2048)
                    except socket.timeout:
                        continue
                    except OSError:
                        return
                    # Answer from a different socket: same IP, new source port.
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as imposter:
                        imposter.sendto(_handle_frame(frame), addr)

        server = _RedirectingServer()
        s = FINSScanner({"rhost": "127.0.0.1"})
        s.configure("127.0.0.1", server.port, 3, "udp")
        try:
            s.connect()
            with pytest.raises(FinsFramingError, match="spoofed or redirected"):
                s.controller_data()
        finally:
            server.close()
            s.close()

    def test_spoofed_source_datagram_is_rejected(self):
        # FINS/UDP is unauthenticated and the SID is guessable (1, 2, 3...),
        # so a valid-looking frame from a DIFFERENT source IP must be
        # rejected - otherwise an off-path forger decides what the scan
        # reports about the target. A same-IP different-port answer is the
        # legitimate server behind NAT rebinding, so only the address is
        # checked.
        s = FINSScanner({"rhost": "10.0.0.9"})
        s.configure("10.0.0.9", 9600, 3, "udp")
        try:
            s.connect()
            make_fins_frame(s._next_sid(), b"\x05\x01", da1=0, sa1=1)
            spoofed = b"\xc0\x00\x02" + b"\x00" * 6 + b"\x01\x02" + b"\x00\x00" + b"X" * 40

            class _FakeSock:
                def sendto(self, _frame, _peer):
                    pass

                def recvfrom(self, _n):
                    return spoofed, ("10.9.9.9", 41000)

            s._sock = _FakeSock()
            with pytest.raises(FinsFramingError, match="spoofed or redirected"):
                s.controller_data()
        finally:
            s._sock = None
            s.close()

    def test_execute_without_connect(self):
        s = FINSScanner({"rhost": "127.0.0.1"})
        with pytest.raises(FinsError, match="not connected"):
            s.execute(b"\x05\x01")


class TestTcpRoundtrip:
    def test_handshake_and_read(self):
        server = MockFinsTcp()
        s = FINSScanner({"rhost": "127.0.0.1"})
        s.configure("127.0.0.1", server.port, 3, "tcp")
        try:
            s.connect()
            assert s.read_words(0x82, 100, 3) == [10, 20, 30]
        finally:
            server.close()
            s.close()

    def test_handshake_rejection_closes_socket(self):
        server = MockFinsTcp(reject_handshake=True)
        s = FINSScanner({"rhost": "127.0.0.1"})
        s.configure("127.0.0.1", server.port, 3, "tcp")
        try:
            with pytest.raises(FinsError, match="0x00000025"):
                s.connect()
            assert s._sock is None  # no FD leak
        finally:
            server.close()

    def test_wrong_protocol_server_is_framing_error(self):
        # An HTTP server: first 4 bytes are "HTTP", not "FINS".
        http = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        http.bind(("127.0.0.1", 0))
        http.listen(1)
        port = http.getsockname()[1]

        def _serve():
            conn, _ = http.accept()
            with conn:
                conn.recv(1024)
                conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")

        threading.Thread(target=_serve, daemon=True).start()

        s = FINSScanner({"rhost": "127.0.0.1"})
        s.configure("127.0.0.1", port, 3, "tcp")
        try:
            with pytest.raises(FinsFramingError, match="magic mismatch"):
                s.connect()
            assert s._sock is None
        finally:
            http.close()


class TestScannerMetadata:
    def test_protocol_name_and_port(self):
        s = FINSScanner({"rhost": "127.0.0.1"})
        assert s.get_protocol_name() == "fins"
        assert s.get_default_port() == 9600
        assert s.check_dependencies() is True

    def test_sid_increments(self):
        s = FINSScanner({"rhost": "127.0.0.1"})
        assert s._next_sid() == 1
        assert s._next_sid() == 2
        s._sid = 255
        assert s._next_sid() == 1  # wraps, skipping 0
