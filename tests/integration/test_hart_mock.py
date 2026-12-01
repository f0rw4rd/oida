#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Integration tests for HART mock server

These tests run against the HART mock server started by docker-compose.
Run: make mock-start first, then pytest tests/integration/test_hart_mock.py
"""

import os
import pytest
import socket
import struct

from tests.service_gate import require_service

# Skip all tests if mock server is not running
pytestmark = [
    pytest.mark.integration,
    pytest.mark.hart,
]

# Ports of the hart-pymock containers (compose: 5090/udp, 5091/tcp and
# multidrop 5092/udp, 5093/tcp). Overridable so the mock can be run from a
# checkout on other ports (HART_UDP_PORT=... python hart_server.py).
PYMOCK_UDP = int(os.environ.get("OIDA_HART_PYMOCK_UDP", "5090"))
PYMOCK_TCP = int(os.environ.get("OIDA_HART_PYMOCK_TCP", "5091"))

# HART-IP header per spec: Version(1) MessageType(1) MessageID(1) Status(1)
# SequenceNumber(2) ByteCount(2), ByteCount = total length incl. header.
# This file used to build and parse frames with the mock's own non-spec
# ">BBHBBH" layout, so test and mock agreed with each other while both
# disagreed with the spec (tshark flagged every reply as malformed).
HARTIP_HEADER = ">BBBBHH"
MSG_SESSION_INIT, MSG_SESSION_CLOSE, MSG_KEEP_ALIVE, MSG_PASS_THROUGH = 0, 1, 2, 3


def hartip_frame(msg_id: int, body: bytes = b"", sequence: int = 1) -> bytes:
    """A spec-correct HART-IP request frame."""
    return struct.pack(HARTIP_HEADER, 1, 0, msg_id, 0, sequence, 8 + len(body)) + body


def parse_hartip_header(data: bytes) -> dict:
    """Parse a reply header and enforce ByteCount == message length."""
    assert len(data) >= 8, f"reply shorter than a header: {data.hex()}"
    version, msg_type, msg_id, status, sequence, byte_count = struct.unpack(HARTIP_HEADER, data[:8])
    assert byte_count == len(data), (
        f"ByteCount {byte_count} != message length {len(data)} (must include the header)"
    )
    return {
        "version": version,
        "msg_type": msg_type,
        "msg_id": msg_id,
        "status": status,
        "sequence": sequence,
    }


def short_frame_pdu(command: int, address: int = 0, data: bytes = b"") -> bytes:
    """HART short-frame request PDU with XOR checksum."""
    pdu = bytes([0x02, address, command, len(data)]) + data
    checksum = 0
    for b in pdu:
        checksum ^= b
    return pdu + bytes([checksum])


def is_mock_running(host: str = "127.0.0.1", port: int = PYMOCK_TCP) -> bool:
    """Check the pure-Python HART-IP mock (hart-pymock) is up and answering.

    Sends a pass-through Command 0 over TCP and expects a HART response PDU.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5)
    try:
        if sock.connect_ex((host, port)) != 0:
            return False

        sock.sendall(hartip_frame(MSG_PASS_THROUGH, short_frame_pdu(0)))

        data = sock.recv(1024)
        # A real command response carries an 8-byte header + a HART PDU.
        return len(data) > 8
    except Exception:
        return False
    finally:
        try:
            sock.close()
        except Exception:
            pass


# Skip all tests if mock is not running
@pytest.fixture(scope="module", autouse=True)
def check_mock_running():
    if not is_mock_running():
        require_service(
            "HART mock server not responding to HART-IP protocol (run: make mock-start)"
        )


class TestHARTMockBasic:
    """Tests against basic HART mock server"""

    HOST = "127.0.0.1"
    UDP_PORT = PYMOCK_UDP
    TCP_PORT = PYMOCK_TCP

    def build_hart_request(self, command: int, address: int = 0, data: bytes = b"") -> bytes:
        """Build a HART-IP pass-through request frame"""
        return hartip_frame(MSG_PASS_THROUGH, short_frame_pdu(command, address, data))

    def parse_response(self, data: bytes) -> dict:
        """Parse HART-IP response"""
        hdr = parse_hartip_header(data)
        version, msg_type, msg_id, status = (
            hdr["version"],
            hdr["msg_type"],
            hdr["msg_id"],
            hdr["status"],
        )

        pdu = data[8:]
        if len(pdu) < 5:
            return {"error": "PDU too short"}

        delimiter = pdu[0]
        address = pdu[1]
        command = pdu[2]
        byte_count = pdu[3]

        # Response code and device status are first 2 bytes of data
        if byte_count >= 2:
            response_code = pdu[4]
            device_status = pdu[5]
            payload = pdu[6 : 4 + byte_count]
        else:
            response_code = 0
            device_status = 0
            payload = b""

        return {
            "version": version,
            "msg_type": msg_type,
            "msg_id": msg_id,
            "status": status,
            "delimiter": delimiter,
            "address": address,
            "command": command,
            "response_code": response_code,
            "device_status": device_status,
            "payload": payload,
        }

    def test_tcp_connect(self):
        """Test TCP connection to mock server"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        try:
            sock.connect((self.HOST, self.TCP_PORT))
            assert sock.getpeername()[0]
        finally:
            sock.close()

    def test_udp_send_receive(self):
        """Test UDP communication with mock server"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(5)
        try:
            # Send Command 0 (Read Unique ID)
            request = self.build_hart_request(0)
            sock.sendto(request, (self.HOST, self.UDP_PORT))

            data, addr = sock.recvfrom(1024)
            assert len(data) > 8

            response = self.parse_response(data)
            assert response["response_code"] == 0  # Success
            assert response["command"] == 0

        finally:
            sock.close()

    def test_command_0_read_unique_id(self):
        """Test Command 0: Read Unique Identifier"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        try:
            sock.connect((self.HOST, self.TCP_PORT))

            request = self.build_hart_request(0)
            sock.sendall(request)

            data = sock.recv(1024)
            response = self.parse_response(data)

            assert response["response_code"] == 0
            assert len(response["payload"]) >= 9  # At least device info

            # Check manufacturer ID is in valid range (official FieldComm Group IDs)
            if len(response["payload"]) > 1:
                manufacturer_id = response["payload"][1]
                assert manufacturer_id in [
                    0x26,
                    0x17,
                    0x37,
                    0x2A,
                ]  # FCG IDs: Emerson, Honeywell, Yokogawa, Siemens

        finally:
            sock.close()

    def test_command_1_read_pv(self):
        """Test Command 1: Read Primary Variable"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        try:
            sock.connect((self.HOST, self.TCP_PORT))

            request = self.build_hart_request(1)
            sock.sendall(request)

            data = sock.recv(1024)
            response = self.parse_response(data)

            assert response["response_code"] == 0
            assert len(response["payload"]) >= 5  # units + float value

            response["payload"][0]
            value = struct.unpack(">f", response["payload"][1:5])[0]

            # Value should be reasonable
            assert -1000 < value < 1000

        finally:
            sock.close()

    def test_command_3_read_dynamic_vars(self):
        """Test Command 3: Read All Dynamic Variables"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        try:
            sock.connect((self.HOST, self.TCP_PORT))

            request = self.build_hart_request(3)
            sock.sendall(request)

            data = sock.recv(1024)
            response = self.parse_response(data)

            assert response["response_code"] == 0
            # Should have current (4) + 4 vars * 5 bytes each = 24 bytes
            assert len(response["payload"]) >= 20

            # Parse loop current
            loop_current = struct.unpack(">f", response["payload"][0:4])[0]
            assert 0 < loop_current < 25  # mA range

        finally:
            sock.close()

    def test_command_13_read_tag(self):
        """Test Command 13: Read Tag, Descriptor, Date"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        try:
            sock.connect((self.HOST, self.TCP_PORT))

            request = self.build_hart_request(13)
            sock.sendall(request)

            data = sock.recv(1024)
            response = self.parse_response(data)

            assert response["response_code"] == 0
            # Tag (6) + Descriptor (12) + Date (3) = 21 bytes
            assert len(response["payload"]) >= 21

        finally:
            sock.close()

    def test_command_15_read_output(self):
        """Test Command 15: Read Output Information"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        try:
            sock.connect((self.HOST, self.TCP_PORT))

            request = self.build_hart_request(15)
            sock.sendall(request)

            data = sock.recv(1024)
            response = self.parse_response(data)

            assert response["response_code"] == 0
            # alarm + transfer + units + upper_range + lower_range + damping
            assert len(response["payload"]) >= 15

        finally:
            sock.close()

    def test_unknown_command_returns_error(self):
        """Test that unknown commands return appropriate error"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        try:
            sock.connect((self.HOST, self.TCP_PORT))

            # Command 255 is not implemented
            request = self.build_hart_request(255)
            sock.sendall(request)

            data = sock.recv(1024)
            response = self.parse_response(data)

            # Should return "command not implemented" (32)
            assert response["response_code"] == 32

        finally:
            sock.close()

    @pytest.mark.parametrize(
        "msg_id", [MSG_SESSION_INIT, MSG_SESSION_CLOSE, MSG_KEEP_ALIVE, MSG_PASS_THROUGH]
    )
    def test_every_message_type_gets_a_spec_reply_over_udp(self, msg_id):
        """Session Close and Keep Alive went unanswered: the old header layout
        read MessageID+Status as one 16-bit id (0x0100 = 256, not 1)."""
        body = {
            MSG_SESSION_INIT: b"\x01\x00\x00\x75\x30",
            MSG_PASS_THROUGH: short_frame_pdu(0),
        }.get(msg_id, b"")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3)
        try:
            sock.sendto(hartip_frame(msg_id, body, sequence=0x1234), (self.HOST, self.UDP_PORT))
            data, _ = sock.recvfrom(1024)
            hdr = parse_hartip_header(data)
            assert hdr["msg_type"] == 1  # response
            assert hdr["msg_id"] == msg_id
            assert hdr["sequence"] == 0x1234  # full 16-bit sequence echoed
        finally:
            sock.close()

    def test_tcp_frames_by_byte_count(self):
        """Two requests in one TCP write must yield two framed replies."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3)
        try:
            sock.connect((self.HOST, self.TCP_PORT))
            sock.sendall(self.build_hart_request(0) + self.build_hart_request(1))
            buf = b""
            while len(buf) < 16:
                buf += sock.recv(1024)
            first_len = struct.unpack(">H", buf[6:8])[0]
            while len(buf) < first_len + 8:
                buf += sock.recv(1024)
            second_len = struct.unpack(">H", buf[first_len + 6 : first_len + 8])[0]
            while len(buf) < first_len + second_len:
                buf += sock.recv(1024)
            assert self.parse_response(buf[:first_len])["command"] == 0
            assert self.parse_response(buf[first_len : first_len + second_len])["command"] == 1
        finally:
            sock.close()

    @pytest.mark.parametrize("transport", ["udp", "tcp"])
    def test_hartip_py_client_session(self, transport):
        """The real hartip-py client (spec-correct) completes a session.
        Over TCP it frames by ByteCount, so the old header-less ByteCount cut
        every reply 8 bytes short; that is why scanner-over-TCP tests against
        this mock had been dropped."""
        hartip = pytest.importorskip("hartip")
        port = self.UDP_PORT if transport == "udp" else self.TCP_PORT
        with hartip.HARTIPClient(self.HOST, port=port, protocol=transport, timeout=3) as c:
            resp = c.read_unique_id()
            assert resp.pdu is not None
            assert resp.pdu.command == 0


class TestHARTMockMultidrop:
    """Tests against multi-drop HART mock server"""

    HOST = "127.0.0.1"
    UDP_PORT = 5092
    TCP_PORT = 5093

    def build_hart_request(self, command: int, address: int = 0, data: bytes = b"") -> bytes:
        """Build a HART-IP pass-through request frame"""
        return hartip_frame(MSG_PASS_THROUGH, short_frame_pdu(command, address, data))

    def parse_response(self, data: bytes) -> dict:
        """Parse HART-IP response"""
        parse_hartip_header(data)

        pdu = data[8:]
        if len(pdu) < 5:
            return {"error": "PDU too short"}

        response_code = pdu[4] if len(pdu) > 4 else 0
        payload = pdu[6 : 4 + pdu[3]] if len(pdu) > 6 else b""

        return {
            "response_code": response_code,
            "payload": payload,
            "command": pdu[2],
            "address": pdu[1],
        }

    @pytest.fixture
    def skip_if_multidrop_not_running(self):
        """Skip if multidrop mock is not running"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            result = sock.connect_ex((self.HOST, self.TCP_PORT))
            sock.close()
            if result != 0:
                require_service("HART multi-drop mock not running")
        except Exception:
            require_service("HART multi-drop mock not running")

    def test_multiple_devices(self, skip_if_multidrop_not_running):
        """Test that multiple devices respond on different addresses"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)

        devices_found = []

        try:
            sock.connect((self.HOST, self.TCP_PORT))

            # Query addresses 0-3
            for addr in range(4):
                request = self.build_hart_request(0, address=addr)
                sock.sendall(request)

                data = sock.recv(1024)
                response = self.parse_response(data)

                if response["response_code"] == 0:
                    devices_found.append(addr)

            # Should find 4 devices
            assert len(devices_found) == 4
            assert devices_found == [0, 1, 2, 3]

        finally:
            sock.close()

    def test_different_manufacturers(self, skip_if_multidrop_not_running):
        """Test that devices have different manufacturers"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)

        manufacturers = []

        try:
            sock.connect((self.HOST, self.TCP_PORT))

            for addr in range(4):
                request = self.build_hart_request(0, address=addr)
                sock.sendall(request)

                data = sock.recv(1024)
                response = self.parse_response(data)

                if response["response_code"] == 0 and len(response["payload"]) > 1:
                    mfr_id = response["payload"][1]
                    manufacturers.append(mfr_id)

            # Should have 4 different manufacturers
            assert len(manufacturers) == 4
            # Check they're the expected FCG IDs: Emerson, Honeywell, Yokogawa, Siemens
            assert set(manufacturers) == {0x26, 0x17, 0x37, 0x2A}

        finally:
            sock.close()


# NOTE: scanner-level coverage (version probe, tag/device-info reads, variable
# reads) lives in test_hart_integration.py, which exercises the oida HART
# scanner CLI against the FieldComm C hipserver. Scanner checks were once
# dropped from this file because TCP sessions "did not work" against this
# mock; the real cause was its non-spec ByteCount (header excluded), which
# made hartip-py's ByteCount-framed TCP reads 8 bytes short. With the header
# fixed, test_hartip_py_client_session covers a real client over UDP and TCP.


class TestHARTScannerAdditionalStatus:
    """Test HART additional status reading against mock server"""

    HOST = "127.0.0.1"
    TCP_PORT = 5091

    def test_scanner_read_additional_status(self):
        """Test HARTScanner can read additional status from mock"""
        from oida.protocols.hart.scanner import HARTScanner

        scanner = HARTScanner(
            {
                "rhost": self.HOST,
                "rport": self.TCP_PORT,
                "protocol": "tcp",
                "timeout": 5,
            }
        )

        try:
            scanner.connect()
            status = scanner.read_additional_status()

            assert status is not None
            assert isinstance(status, dict)

        finally:
            scanner.disconnect()


# TestHARTScannerIntegration removed - its scanner.connect()/read_device_info()/
# read_all_variables() class-API checks are covered by test_hart_integration.py
# against the FieldComm C hipserver (see note above).


class TestHARTMockDeviceLock:
    """Command 71 (Lock Device) and 76 (Read Lock Device State).

    Cmd 71 carries one lock-code byte and no password; Cmd 76 returns a status
    bitfield. The FieldComm hipserver/hipflowapp stacks implement neither, so
    this mock is the only lock target. hartip-py sends these as long frames
    once it knows the unique ID, which also covers long-frame addressing.
    """

    def test_lock_unlock_round_trip(self):
        from oida.protocols.hart.mixins.security import (
            LOCK_STATUS_BY_PRIMARY,
            LOCK_STATUS_LOCKED,
        )
        from oida.protocols.hart.scanner import HARTScanner, LockState

        scanner = HARTScanner(
            {"rhost": "127.0.0.1", "rport": PYMOCK_UDP, "protocol": "udp", "timeout": 5}
        )
        scanner.connect()
        try:
            assert scanner.read_device_info() is not None
            assert scanner.read_lock_state() == LockState.UNLOCKED

            assert scanner.try_lock() is True
            assert scanner.read_lock_status() == LOCK_STATUS_LOCKED | LOCK_STATUS_BY_PRIMARY
            assert scanner.read_lock_state() == LockState.LOCKED
        finally:
            assert scanner.try_unlock() is True
            scanner.disconnect()

    def test_cmd71_ignores_trailing_bytes(self):
        """Extra request bytes are ignored, so OIDA's old 7-byte "lock code"
        payload unlocked any device and every wordlist entry "worked"."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(5)
        try:
            pdu = short_frame_pdu(71, 0, bytes.fromhex("00c72cf4820820"))
            sock.sendto(hartip_frame(MSG_PASS_THROUGH, pdu), ("127.0.0.1", PYMOCK_UDP))
            data, _ = sock.recvfrom(1024)
        finally:
            sock.close()
        response = TestHARTMockBasic().parse_response(data)
        assert response["command"] == 71
        assert response["response_code"] == 0
        assert response["payload"] == b"\x00"
