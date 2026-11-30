"""MCScanner unit tests - real socket round-trips against a threaded mock.

The mock PLC mirrors docker/mocks/services/mc/mock/mc_plc.py (the same
3E binary frame layout pymcprotocol implements), so the genuine
pymcprotocol client parses every byte for real.
"""

import socket
import socketserver
import struct
import threading

import pytest

from oida.protocols.mc.scanner import MAX_POINTS, MCScanner, McConnectError, McError


class MockMcPlc:
    """Threaded MELSEC 3E responder on a loopback ephemeral port."""

    DEVICE_D = 0xA8
    DEVICE_M = 0x90
    WORDS = {addr: 1000 + addr for addr in range(200)}
    WORDS[100] = 4242
    WORDS[101] = -7
    BITS = {addr: addr % 3 == 0 for addr in range(64)}
    ops: list[str] = []
    # command -> end code the PLC answers with instead of executing it
    reject: dict[int, int] = {}

    def __init__(self):
        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Handler)
        self.server.allow_reuse_address = True
        self.server.daemon_threads = True
        self.server.MockRef = self
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        mock: MockMcPlc = self.server.MockRef
        conn: socket.socket = self.request
        while True:
            try:
                request = conn.recv(4096)
            except OSError:
                return
            if not request:
                return
            conn.sendall(self._handle(request, mock))

    @staticmethod
    def _device(payload, offset):
        number = int.from_bytes(payload[offset : offset + 3], "little")
        return number, payload[offset + 3]

    @classmethod
    def _response(cls, data, end_code=0x0000):
        return (
            (0xD000).to_bytes(2, "big")
            + bytes([0x00, 0xFF])
            + struct.pack("<H", 0x03FF)
            + bytes([0x00])
            + struct.pack("<H", 2 + len(data))
            + struct.pack("<H", end_code)
            + data
        )

    @classmethod
    def _handle(cls, request, mock):
        if len(request) < 15 or request[0:2] != b"\x50\x00":
            return cls._response(b"", 0xC059)
        command = struct.unpack_from("<H", request, 11)[0]
        subcommand = struct.unpack_from("<H", request, 13)[0]
        payload = request[15:]
        if command in mock.reject:
            return cls._response(b"", mock.reject[command])
        if command == 0x0101:
            return cls._response(b"Q06UDVCPU".ljust(16, b"\x00") + struct.pack("<H", 0x0263))
        if command == 0x0401:
            number, code = cls._device(payload, 0)
            size = struct.unpack_from("<H", payload, 4)[0]
            if subcommand == 0x0000:
                if code != mock.DEVICE_D:
                    return cls._response(b"", 0xC059)
                data = b"".join(
                    struct.pack("<h", mock.WORDS.get(number + i, 0)) for i in range(size)
                )
                return cls._response(data)
            if subcommand == 0x0001:
                if code != mock.DEVICE_M:
                    return cls._response(b"", 0xC059)
                packed = bytearray((size + 1) // 2)
                for i in range(size):
                    if mock.BITS.get(number + i, False):
                        packed[i // 2] |= 1 << (4 if i % 2 == 0 else 0)
                return cls._response(bytes(packed))
            return cls._response(b"", 0xC059)
        # Command numbers as pymcprotocol sends them for Q-series
        # (type3e.py): run/stop/pause/latchclear/reset are 0x1001-0x1006,
        # unlock/lock are 0x1630/0x1631 (not the 0x06xx from the docs).
        remote_ops = {
            0x1001: "remote_run",
            0x1002: "remote_stop",
            0x1003: "remote_pause",
            0x1005: "remote_latchclear",
            0x1006: "remote_reset",
            0x1630: "remote_unlock",
            0x1631: "remote_lock",
        }
        if command in remote_ops:
            mock.ops.append(remote_ops[command])
            return cls._response(b"")
        return cls._response(b"", 0xC059)


@pytest.fixture
def mock_plc():
    plc = MockMcPlc()
    plc.ops = []
    plc.reject = {}
    yield plc
    plc.close()


def _scanner(plc, timeout=3):
    s = MCScanner({"rhost": "127.0.0.1"})
    s.configure("127.0.0.1", plc.port, timeout, "Q")
    return s


class TestRoundtrip:
    def test_read_identity(self, mock_plc):
        s = _scanner(mock_plc)
        try:
            assert s.read_identity() == {"cpu_type": "Q06UDVCPU", "cpu_code": "0263"}
        finally:
            s.disconnect(None)

    def test_read_words_signed(self, mock_plc):
        s = _scanner(mock_plc)
        try:
            words = s.read_words("D100", 3)
            assert words[0] == 4242
            assert words[1] == -7  # client decodes words as signed
            assert words[2] == 1102
        finally:
            s.disconnect(None)

    def test_read_bits(self, mock_plc):
        s = _scanner(mock_plc)
        try:
            bits = s.read_bits("M0", 6)
            assert bits == [True, False, False, True, False, False]
        finally:
            s.disconnect(None)

    def test_read_count_clamped(self, mock_plc):
        s = _scanner(mock_plc)
        try:
            words = s.read_words("D0", 10_000)
            assert len(words) == MAX_POINTS
        finally:
            s.disconnect(None)

    def test_remote_ops_reach_the_plc(self, mock_plc):
        s = _scanner(mock_plc)
        try:
            s.connect()
            s.remote_stop()
            s.remote_run(2, True)
            s.remote_pause(False)
            s.remote_latchclear()
            s.remote_reset()
            # Q-series passwords are exactly 4 ASCII chars (pymcprotocol
            # enforces this client-side).
            s.remote_lock("1234", False)
            s.remote_unlock("1234", False)
            assert mock_plc.ops == [
                "remote_stop",
                "remote_run",
                "remote_pause",
                "remote_latchclear",
                "remote_reset",
                "remote_lock",
                "remote_unlock",
            ]
        finally:
            s.disconnect(None)

    def test_end_code_surfaces_as_mc_error(self, mock_plc):
        s = _scanner(mock_plc)
        try:
            s.connect()
            # X devices (bit batch with word code path) are unsupported ->
            # 0xC059 end code -> pymcprotocol raises -> McError.
            with pytest.raises(McError):
                s.read_words("X0", 2)
        finally:
            s.disconnect(None)

    def test_rejected_remote_op_is_mc_error_with_end_code(self, mock_plc):
        # A PLC refusing remote STOP (e.g. remote ops disabled) answers with
        # a non-zero end code; pymcprotocol raises its own MCProtocolError,
        # which must reach the runner as McError, not abort the scan.
        mock_plc.reject = {0x1002: 0x4013}
        s = _scanner(mock_plc)
        try:
            with pytest.raises(McError) as exc:
                s.remote_stop()
            assert exc.value.end_code == "0x4013"
            assert "remote_stop" not in mock_plc.ops
        finally:
            s.disconnect(None)

    def test_locked_port_read_identity_carries_c201(self, mock_plc):
        # A remote-password-locked port refuses read_cputype with 0xC201;
        # the runner keys its locked-port path on this end code.
        mock_plc.reject = {0x0101: 0xC201}
        s = _scanner(mock_plc)
        try:
            with pytest.raises(McError) as exc:
                s.read_identity()
            assert exc.value.end_code == "0xC201"
        finally:
            s.disconnect(None)

    def test_unsupported_remote_op_carries_c059(self, mock_plc):
        mock_plc.reject = {0x1003: 0xC059}
        s = _scanner(mock_plc)
        try:
            with pytest.raises(McError) as exc:
                s.remote_pause(False)
            assert exc.value.end_code == "0xC059"
        finally:
            s.disconnect(None)

    def test_remote_op_argument_check_stays_value_error(self, mock_plc):
        s = _scanner(mock_plc)
        try:
            with pytest.raises(ValueError):
                s.remote_run(7, False)
        finally:
            s.disconnect(None)

    def test_reset_after_connect_is_not_connect_error(self):
        # Accept the TCP connect, then drop the session with an RST.
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def _serve():
            conn, _ = srv.accept()
            conn.recv(1024)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            conn.close()

        threading.Thread(target=_serve, daemon=True).start()
        s = MCScanner({"rhost": "127.0.0.1"})
        s.configure("127.0.0.1", port, 3, "Q")
        try:
            with pytest.raises(McError) as exc:
                s.read_identity()
            assert not isinstance(exc.value, McConnectError)
            assert isinstance(exc.value.__cause__, ConnectionResetError)
        finally:
            s.disconnect(None)
            srv.close()

    def test_connect_refused_is_mc_error(self):
        s = MCScanner({"rhost": "127.0.0.1"})
        s.configure("127.0.0.1", 45672, 2, "Q")
        with pytest.raises(McConnectError, match="MC connect"):
            s.connect()

    def test_wrong_protocol_is_mc_error(self):
        # An HTTP server: pymcprotocol's parser fails on the response.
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
        s = MCScanner({"rhost": "127.0.0.1"})
        s.configure("127.0.0.1", port, 3, "Q")
        try:
            with pytest.raises(McError):
                s.read_identity()
        finally:
            http.close()


class TestScannerMetadata:
    def test_protocol_name_and_port(self):
        s = MCScanner({"rhost": "127.0.0.1"})
        assert s.get_protocol_name() == "mc"
        assert s.get_default_port() == 5007

    def test_check_dependencies(self):
        s = MCScanner({"rhost": "127.0.0.1"})
        assert s.check_dependencies() is True

    def test_bad_plctype_rejected(self):
        s = MCScanner({"rhost": "127.0.0.1"})
        with pytest.raises(ValueError, match="Unknown MC PLC type"):
            s.configure("127.0.0.1", 5007, 5, "S7")
