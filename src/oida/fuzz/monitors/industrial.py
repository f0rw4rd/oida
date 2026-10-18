"""Industrial Control Systems (ICS) protocol monitors for fuzzing."""

import errno
import socket
import struct
import time
from enum import IntEnum, auto
from typing import Optional

from oida.fuzz.monitors.base import ProtocolBaseline, ProtocolMonitor
from oida.fuzz.monitors.opcua import OPCUAMonitor


class IEC104States(IntEnum):
    """IEC 60870-5-104 connection states."""

    DISCONNECTED = auto()
    ACTIVE = auto()
    ERROR = auto()


class ModbusMonitor(ProtocolMonitor):
    """
    Monitor for Modbus TCP protocol that checks service responsiveness.

    Sends Modbus Read Holding Registers requests to verify the Modbus server
    is responsive and compares responses against an established baseline.

    Args:
        host: Target hostname or IP
        port: Target port (default: 502)
        timeout: Connection/receive timeout in seconds (default: 0.1)
        check_interval: Check every N test cases (default: 100)
        retry_count: Number of retries before failure (default: 1)
        failure_threshold: Consecutive failures before reporting down (default: 1)
        unit_id: Unit id probed and expected in the reply (default: 1)

    Returns:
        True if server responds correctly to Modbus request, False otherwise
    """

    def __init__(
        self,
        host: str,
        port: int = 502,
        timeout: float = 0.5,
        check_interval: int = 100,
        retry_count: int = 2,
        failure_threshold: int = 2,
        unit_id: int = 1,
    ):
        super().__init__(
            host=host,
            port=port,
            timeout=timeout,
            check_interval=check_interval,
            retry_count=retry_count,
            failure_threshold=failure_threshold,
        )
        self.PROBE_UNIT_ID = unit_id

        # Legacy: baseline_function_code for backwards compatibility
        # New code should use self.baseline.get_field('function_code')
        self.baseline_function_code: Optional[int] = None

    def _create_read_request(self) -> bytes:
        """Create a simple Modbus read holding registers request"""
        transaction_id = struct.pack(">H", 1)  # Transaction ID: 1
        protocol_id = struct.pack(">H", 0)  # Protocol ID: 0 (Modbus)
        length = struct.pack(">H", 6)  # Length: 6 bytes
        unit_id = struct.pack("B", self.PROBE_UNIT_ID)
        function_code = struct.pack("B", 0x03)  # Function 3: Read Holding Registers
        start_addr = struct.pack(">H", 0)  # Starting Address: 0
        quantity = struct.pack(">H", 1)  # Quantity: 1 register

        return (
            transaction_id + protocol_id + length + unit_id + function_code + start_addr + quantity
        )

    # Fields of the probe built by _create_read_request(); a reply must echo
    # the transaction id and unit id back.
    PROBE_TRANSACTION_ID = 1
    PROBE_UNIT_ID = 1
    PROBE_FC = 0x03

    def _reply_matches_probe(self, response: bytes) -> bool:
        """True if ``response`` is a well-framed MBAP reply to our probe.

        A reflector that echoes the request back carries the same transaction
        id, unit id and FC 3, so those alone do not prove a Modbus server
        answered. The MBAP length must also match the bytes received and the
        PDU shape: a normal FC 3 reply is FC + byte count + data (length 3 +
        byte count); an exception reply is FC|0x80 + code (length 3).
        """
        if len(response) < 9:
            return False
        tid, pid, length = struct.unpack(">HHH", response[:6])
        if tid != self.PROBE_TRANSACTION_ID or pid != 0:
            return False
        if response[6] != self.PROBE_UNIT_ID:
            return False
        if length != len(response) - 6:
            return False
        function_code = response[7]
        if function_code == self.PROBE_FC:
            byte_count = response[8]
            return byte_count > 0 and length == 3 + byte_count
        if function_code == (self.PROBE_FC | 0x80):
            return length == 3
        return False

    def _store_baseline(self, response: bytes, fuzz_data_logger=None):
        """Store the first successful response as baseline"""
        function_code = response[7] if len(response) > 7 else None

        # Use standardized ProtocolBaseline
        self.baseline = ProtocolBaseline(
            raw_response=response,
            parsed_fields={
                "function_code": function_code,
                "protocol_id": struct.unpack(">H", response[2:4])[0] if len(response) > 4 else None,
            },
        )

        # Legacy attributes for backwards compatibility
        self.baseline_response = response
        self.baseline_function_code = function_code
        self.baseline_established = True

        if fuzz_data_logger:
            fuzz_data_logger.log_info(
                f"ModbusMonitor: Baseline established (FC={function_code}, "
                f"response={response.hex()})"
            )

    def _compare_responses(self, current: bytes, fuzz_data_logger=None) -> bool:
        """Compare current response against baseline"""
        if len(current) < 9:
            if fuzz_data_logger:
                fuzz_data_logger.log_fail(
                    f"ModbusMonitor: Response too short ({len(current)} bytes)"
                )
            return False

        current_function_code = current[7]

        # Check if function code changed (especially to error response)
        if self.baseline_function_code is not None:
            if current_function_code != self.baseline_function_code:
                # Check if it became an error response (function code + 0x80)
                if current_function_code == self.baseline_function_code + 0x80:
                    if fuzz_data_logger:
                        fuzz_data_logger.log_fail(
                            f"ModbusMonitor: Modbus error response received "
                            f"(FC={current_function_code:#04x}, expected {self.baseline_function_code:#04x})"
                        )
                    return False
                elif current_function_code >= 0x80:
                    if fuzz_data_logger:
                        fuzz_data_logger.log_fail(
                            f"ModbusMonitor: Unexpected error response "
                            f"(FC={current_function_code:#04x})"
                        )
                    return False

        return True

    def _check_alive_once(self, fuzz_data_logger=None) -> bool:
        """Single attempt to check if Modbus service is responsive"""
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            self.logger.debug(f"Connecting to Modbus server {self.host}:{self.port}")
            sock.connect((self.host, self.port))
            # Connect succeeded: remaining failures are UNRESPONSIVE-class.
            self._set_probe_evidence("timeout")

            # Send Modbus read request
            request = self._create_read_request()
            self.logger.debug(f"Sending Modbus read request: {request.hex()}")
            sock.send(request)

            # Read response (minimum valid response is 9 bytes)
            response = sock.recv(256)
            self.logger.debug(f"Received response: {response.hex() if response else 'empty'}")
            if response:
                self._set_probe_evidence("bad-reply")

            # Check if response is valid Modbus format
            if len(response) >= 9 and not self._reply_matches_probe(response):
                self.logger.warning(
                    f"Modbus reply does not match the probe (echo or foreign frame): "
                    f"{response[:16].hex()}"
                )
            elif len(response) >= 9:
                protocol_id = struct.unpack(">H", response[2:4])[0]
                function_code = response[7]
                probe_fc = 0x03  # _create_read_request() sends Read Holding Registers

                # Liveness is distinct from content-drift: a well-framed reply to
                # our probe - a normal read OR a legal Modbus exception (FC|0x80) -
                # proves the target is still answering. Only route the *normal*
                # reply through the baseline/drift comparison; an exception reply
                # (e.g. IllegalFunction because a fuzz case corrupted state) is a
                # live target, not a crash, so it must NOT be scored as DOWN.
                if protocol_id == 0 and function_code == probe_fc:
                    # Store baseline on first success
                    if not self.baseline_established:
                        self._store_baseline(response, fuzz_data_logger)
                        self.logger.display(f"Modbus baseline established (FC={function_code})")
                        self._set_probe_evidence("ok")
                        return True

                    # Compare against baseline
                    ok = self._compare_responses(response, fuzz_data_logger)
                    if ok:
                        self._set_probe_evidence("ok")
                    return ok
                elif protocol_id == 0 and function_code == (probe_fc | 0x80):
                    # Legal Modbus exception reply - target is alive.
                    self.logger.debug(f"Modbus exception reply (FC={function_code:#04x}) - alive")
                    if fuzz_data_logger:
                        fuzz_data_logger.log_info(
                            f"ModbusMonitor: exception reply FC={function_code:#04x} - target alive"
                        )
                    self._set_probe_evidence("ok")
                    return True
                else:
                    self.logger.warning(f"Modbus unexpected response: FC={function_code:#04x}")

            self.logger.warning(f"Invalid Modbus response format ({len(response)} bytes)")
            if fuzz_data_logger:
                fuzz_data_logger.log_info("ModbusMonitor: Invalid Modbus response format")
            return False  # "bad-reply"

        except ConnectionRefusedError:
            self._set_probe_evidence("refused")
            self.logger.warning(
                f"Modbus connection refused {self.host}:{self.port} (process gone?)"
            )
            if fuzz_data_logger:
                fuzz_data_logger.log_info("ModbusMonitor: Connection refused")
            return False
        except ConnectionResetError:
            self._set_probe_evidence("reset")
            self.logger.warning("Modbus connection reset during probe (crash in progress?)")
            if fuzz_data_logger:
                fuzz_data_logger.log_info("ModbusMonitor: Connection reset")
            return False
        except socket.timeout:
            self._set_probe_evidence("timeout")
            self.logger.warning(f"Modbus connection timeout ({self.timeout}s)")
            if fuzz_data_logger:
                fuzz_data_logger.log_info("ModbusMonitor: Connection timeout")
            return False
        except Exception as e:
            if isinstance(e, OSError) and e.errno in (errno.ECONNREFUSED, errno.ECONNRESET):
                self._set_probe_evidence("refused" if e.errno == errno.ECONNREFUSED else "reset")
            else:
                self._set_probe_evidence("unknown")
            self.logger.warning(f"Modbus error: {e}")
            if fuzz_data_logger:
                fuzz_data_logger.log_info(f"ModbusMonitor: Error - {str(e)}")
            return False
        finally:
            if sock:
                try:
                    sock.close()
                except (OSError, AttributeError) as e:
                    self.logger.debug(f"Socket close error: {e}")


class IEC104Monitor(ProtocolMonitor):
    """
    IEC 60870-5-104 Protocol Monitor using TESTFR frames.

    IEC 104 is a SCADA protocol for electrical substations. This monitor sends
    TESTFR (Test Frame) U-format frames and verifies TESTFR ACK responses to
    ensure the connection is alive and the server is responsive.

    Protocol Details:
    - TESTFR request:  0x68 0x04 0x43 0x00 0x00 0x00
    - TESTFR response: 0x68 0x04 0x83 0x00 0x00 0x00
    - Byte 2: 0x43 = TESTFR act, 0x83 = TESTFR con (confirmation)

    Args:
        host: Target hostname or IP
        port: Target port (default: 2404)
        timeout: Connection timeout in seconds (default: 2)
        check_interval: Check every N test cases (default: 3)
        retry_count: Number of retries before failure (default: 2)
        failure_threshold: Consecutive failures before reporting down (default: 2)

    Returns:
        True if server responds correctly to TESTFR, False otherwise
    """

    def __init__(
        self,
        host: str,
        port: int = 2404,
        timeout: int = 2,
        check_interval: int = 3,
        retry_count: int = 2,
        failure_threshold: int = 2,
    ):
        super().__init__(
            host=host,
            port=port,
            timeout=float(timeout),
            check_interval=check_interval,
            retry_count=retry_count,
            failure_threshold=failure_threshold,
        )

        # IEC 104-specific state
        self.socket: Optional[socket.socket] = None
        self.state = IEC104States.DISCONNECTED

    def _create_testfr(self) -> bytes:
        """Create TESTFR U-format frame (test frame activation)"""
        return bytes([0x68, 0x04, 0x43, 0x00, 0x00, 0x00])

    def _connect(self) -> bool:
        """Establish TCP connection to IEC 104 server"""
        try:
            if self.socket:
                self.socket.close()

            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.settimeout(self.timeout)
            self.logger.debug(f"Connecting to IEC 104 server {self.host}:{self.port}")
            self.socket.connect((self.host, self.port))
            self.state = IEC104States.ACTIVE
            self.logger.display("IEC 104 connection established")
            return True

        except socket.timeout as e:
            self._set_probe_evidence_from_error(e)
            self.state = IEC104States.ERROR
            self.logger.warning(f"IEC 104 connection timeout ({self.timeout}s)")
            return False
        except Exception as e:
            self._set_probe_evidence_from_error(e)
            self.state = IEC104States.ERROR
            self.logger.warning(f"IEC 104 connection failed: {e}")
            return False

    def _reset_socket(self) -> None:
        """Close and reset socket so next check attempt reconnects."""
        if self.socket:
            try:
                self.socket.close()
            except Exception as e:
                self.logger.debug(f"self.socket.close(): {e}")
        self.socket = None
        self.state = IEC104States.DISCONNECTED

    def _check_alive_once(self, fuzz_data_logger=None) -> bool:
        """Single attempt to send TESTFR and verify TESTFR ACK response"""
        try:
            if not self.socket:
                self.logger.debug("No socket, attempting connection")
                if not self._connect() or not self.socket:
                    self.logger.warning("IEC 104 connection failed")
                    return False

            # Connected: a failure from here on is UNRESPONSIVE-class.
            self._set_probe_evidence("timeout")
            testfr = self._create_testfr()
            self.logger.debug(f"Sending TESTFR: {testfr.hex()}")
            self.socket.send(testfr)
            self.socket.settimeout(self.timeout)

            response = self.socket.recv(6)
            self.logger.debug(f"Received: {response.hex() if response else 'empty'}")

            if response:
                self._set_probe_evidence("bad-reply")

            # Verify TESTFR ACK: must be 6 bytes with 0x83 at byte 2
            if len(response) == 6 and response[2] == 0x83:
                # Store baseline on first success
                if not self.baseline_established:
                    self.baseline = ProtocolBaseline(
                        raw_response=response,
                        parsed_fields={
                            "apdu_type": "U-format",
                            "control_field": response[2],
                            "testfr_ack": True,
                        },
                    )
                    # Legacy attribute for backwards compatibility
                    self.baseline_response = response
                    self.baseline_established = True
                    self.logger.display(f"IEC 104 baseline established: {response.hex()}")

                # Compare with baseline (using standardized baseline)
                if self.baseline is None:
                    return False
                baseline_raw = self.baseline.raw_response
                if response != baseline_raw:
                    self.logger.warning(
                        f"TESTFR response changed! Expected: {baseline_raw.hex()}, Got: {response.hex()}"
                    )
                    if fuzz_data_logger:
                        fuzz_data_logger.log_info(
                            f"IEC 104 TESTFR response changed! "
                            f"Expected: {baseline_raw.hex()}, "
                            f"Got: {response.hex()}"
                        )
                    # Response changed - reset socket to get fresh connection
                    self._reset_socket()
                    return False

                self.logger.debug("TESTFR ACK received successfully")
                self._set_probe_evidence("ok")
                return True
            else:
                self.logger.warning(
                    f"Invalid TESTFR response: {response.hex() if response else 'empty'} "
                    f"(expected 6 bytes with 0x83 at byte 2)"
                )
                if fuzz_data_logger:
                    fuzz_data_logger.log_info(
                        f"IEC 104 invalid TESTFR response: {response.hex() if response else 'empty'}"
                    )
                # Invalid/empty response - reset socket so next attempt reconnects
                self._reset_socket()
                return False

        except socket.timeout as e:
            self._set_probe_evidence_from_error(e)
            self.logger.warning(f"IEC 104 TESTFR timeout ({self.timeout}s)")
            if fuzz_data_logger:
                fuzz_data_logger.log_info("IEC 104 TESTFR timeout")
            # Reset socket so next attempt reconnects
            self._reset_socket()
            return False
        except Exception as e:
            self._set_probe_evidence_from_error(e)
            self.logger.warning(f"IEC 104 TESTFR failed: {e}")
            if fuzz_data_logger:
                fuzz_data_logger.log_info(f"IEC 104 TESTFR attempt failed: {e}")
            # Reset socket so next attempt reconnects (fixes "Broken pipe" loops)
            self._reset_socket()
            return False


class MMSMonitor(ProtocolMonitor):
    """
    MMS (Manufacturing Message Specification) Protocol Monitor.

    Sends MMS Identify requests to verify the MMS server is responsive.
    Used for TASE.2/ICCP and IEC 61850 protocol fuzzing.

    The monitor establishes an ISO-on-TCP connection (RFC 1006), sends
    an MMS Initiate request followed by an Identify request, and validates
    the response.

    Args:
        host: Target hostname or IP
        port: Target port (default: 102 for MMS/ISO-on-TCP)
        timeout: Connection timeout in seconds (default: 5)
        check_interval: Check every N test cases (default: 3)
        retry_count: Number of retries before failure (default: 2)
        failure_threshold: Consecutive failures before reporting down (default: 2)

    Returns:
        True if server responds to MMS Identify, False otherwise
    """

    # TPKT header: version (3), reserved (0), length (2 bytes)
    TPKT_VERSION = 0x03

    # COTP CR (Connection Request) for ISO-on-TCP
    COTP_CR = bytes(
        [
            0x11,  # Length
            0xE0,  # CR (Connection Request)
            0x00,
            0x00,  # DST-REF
            0x00,
            0x01,  # SRC-REF
            0x00,  # Class 0
            0xC0,
            0x01,
            0x0A,  # Parameter: TPDU size (1024)
            0xC1,
            0x02,
            0x00,
            0x01,  # Parameter: src-tsap
            0xC2,
            0x02,
            0x00,
            0x01,  # Parameter: dst-tsap
        ]
    )

    # COTP DT (Data Transfer)
    COTP_DT = bytes([0x02, 0xF0, 0x80])  # Length, DT, EOT

    def __init__(
        self,
        host: str,
        port: int = 102,
        timeout: int = 5,
        check_interval: int = 3,
        retry_count: int = 2,
        failure_threshold: int = 2,
    ):
        super().__init__(
            host=host,
            port=port,
            timeout=float(timeout),
            check_interval=check_interval,
            retry_count=retry_count,
            failure_threshold=failure_threshold,
        )

        # MMS-specific state
        self.socket: Optional[socket.socket] = None
        self.connected = False

    # MMS PDU tags of the requests this monitor sends (confirmed-RequestPDU
    # and initiate-RequestPDU). A reply starting with one is our own probe
    # reflected back, not a server answer.
    _REQUEST_PDU_TAGS = (0xA0, 0xA8)

    def _is_data_reply(self, response: bytes, sent: bytes) -> bool:
        """True if ``response`` is a TPKT + COTP DT frame that is not our probe.

        Rejects short frames, non-TPKT data, any COTP TPDU other than DT
        (a Disconnect Request 0x80 or Error 0x70 means the session is being
        torn down, not that the server answered) and an echo of the request.
        """
        if len(response) < 8 or response[0] != self.TPKT_VERSION:
            return False
        tpkt_len = (response[2] << 8) | response[3]
        if tpkt_len < 8 or tpkt_len > len(response):
            return False
        cotp_li = response[4]
        if cotp_li < 2 or response[5] != 0xF0:
            return False
        if response == sent:
            return False
        payload_off = 5 + cotp_li
        if payload_off < tpkt_len and response[payload_off] in self._REQUEST_PDU_TAGS:
            return False
        return True

    # Session ACCEPT SPDU (ISO 8327) and a bare MMS initiate-ResponsePDU.
    _ASSOC_ACCEPT_TAGS = (0x0E, 0xA9)

    @classmethod
    def _is_association_accept(cls, response: bytes) -> bool:
        """True when a COTP DT reply carries a Session ACCEPT / Initiate-Response."""
        payload_off = 5 + response[4]
        return payload_off < len(response) and response[payload_off] in cls._ASSOC_ACCEPT_TAGS

    def _build_tpkt(self, data: bytes) -> bytes:
        """Wrap data in TPKT header (RFC 1006)."""
        length = len(data) + 4  # TPKT header is 4 bytes
        return bytes([self.TPKT_VERSION, 0x00, (length >> 8) & 0xFF, length & 0xFF]) + data

    def _build_mms_initiate(self) -> bytes:
        """Build MMS Initiate-RequestPDU."""
        from oida.fuzz.core.codecs.mms import MMSCodec

        codec = MMSCodec()
        return codec.build_initiate_request()

    def _build_mms_identify(self) -> bytes:
        """Build MMS Identify request."""
        from oida.fuzz.core.codecs.mms import MMSCodec

        codec = MMSCodec()
        return codec.build_identify_request()

    def _build_initiate_packet(self) -> bytes:
        """TPKT + COTP DT + Session CONNECT + Presentation CP + ACSE AARQ + Initiate."""
        from oida.fuzz.primitives.osi import MMSStackBuilder

        return MMSStackBuilder().build_initiate_request(self._build_mms_initiate())

    def _build_identify_packet(self) -> bytes:
        """TPKT + COTP DT + Session GT/DT + Presentation PDV-list + Identify."""
        from oida.fuzz.primitives.osi import MMSStackBuilder

        return MMSStackBuilder().build_data_transfer(self._build_mms_identify())

    def _connect(self) -> bool:
        """Establish ISO-on-TCP connection and MMS session."""
        try:
            if self.socket:
                try:
                    self.socket.close()
                except Exception as e:
                    self.logger.debug(f"Socket close error: {e}")

            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.settimeout(self.timeout)
            self.logger.debug(f"Connecting to MMS server {self.host}:{self.port}")
            self.socket.connect((self.host, self.port))
            # Connected: a failure from here on is UNRESPONSIVE-class.
            self._set_probe_evidence("timeout")

            # Send TPKT + COTP Connection Request
            cr_packet = self._build_tpkt(self.COTP_CR)
            self.logger.debug(f"Sending COTP Connection Request: {cr_packet.hex()}")
            self.socket.send(cr_packet)

            # Receive COTP Connection Confirm
            response = self.socket.recv(256)
            self.logger.debug(f"Received COTP response: {response.hex() if response else 'empty'}")
            if len(response) < 7:
                self._set_probe_evidence("bad-reply" if response else "timeout")
                self.logger.warning(f"COTP response too short ({len(response)} bytes)")
                return False

            # Check for COTP CC (Connection Confirm) - byte after TPKT header
            if response[5] != 0xD0:  # CC = 0xd0
                self._set_probe_evidence("bad-reply")
                self.logger.warning(f"Expected COTP CC (0xd0), got {response[5]:#04x}")
                return False

            # Send MMS Initiate Request
            # Real stacks (ISO 8327/8823 + ACSE) need the Session CONNECT /
            # Presentation CP / ACSE AARQ around the Initiate, as the fuzzer sends it.
            init_packet = self._build_initiate_packet()
            self.logger.debug("Sending MMS Initiate Request")
            self.socket.send(init_packet)

            # Receive MMS Initiate Response
            response = self.socket.recv(512)
            self.logger.debug(f"Received MMS Initiate response ({len(response)} bytes)")
            if len(response) < 10:
                self._set_probe_evidence("bad-reply" if response else "timeout")
                self.logger.warning(f"MMS Initiate response too short ({len(response)} bytes)")
                return False
            if not self._is_data_reply(response, init_packet):
                self._set_probe_evidence("bad-reply")
                self.logger.warning(
                    f"MMS Initiate reply is not a COTP DT data frame: {response[:16].hex()}"
                )
                return False

            if not self._is_association_accept(response):
                # Session REFUSE/ABORT (or a presentation/ACSE reject) in a DT
                # frame is not an established association.
                self._set_probe_evidence("bad-reply")
                self.logger.warning(f"MMS association not accepted: {response[:16].hex()}")
                return False

            self.connected = True
            self.logger.display("MMS session established")
            return True

        except socket.timeout as e:
            self._set_probe_evidence_from_error(e)
            self.logger.warning(f"MMS connection timeout ({self.timeout}s)")
            self.connected = False
            return False
        except Exception as e:
            self._set_probe_evidence_from_error(e)
            self.logger.warning(f"MMS connection error: {e}")
            self.connected = False
            return False

    def _check_alive_once(self, fuzz_data_logger=None) -> bool:
        """Single attempt to send MMS Identify request and verify response."""
        try:
            reused = bool(self.socket and self.connected)
            if not reused:
                self.logger.debug("No MMS session, attempting connection")
                if not self._connect() or not self.socket:
                    self.logger.warning("MMS connection failed")
                    if fuzz_data_logger:
                        fuzz_data_logger.log_info("MMSMonitor: Failed to connect")
                    return False

            try:
                identify_packet, response = self._identify_roundtrip()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                if not reused:
                    raise
                response = b""

            if not response and reused:
                # The kept-alive session was closed by the peer (idle timeout,
                # session limit, restart). That says nothing about the server
                # being down: drop the dead socket and probe once on a fresh
                # session instead of failing every probe on the stale one.
                self.logger.debug("MMS session closed by peer, reconnecting")
                self.connected = False
                if not self._connect() or not self.socket:
                    self.logger.warning("MMS reconnect failed")
                    if fuzz_data_logger:
                        fuzz_data_logger.log_info("MMSMonitor: Failed to reconnect")
                    return False
                identify_packet, response = self._identify_roundtrip()

            # A session is up and the probe went out: failures from here on
            # are UNRESPONSIVE-class (an empty reply means the peer closed).
            self._set_probe_evidence("bad-reply" if response else "timeout")

            if len(response) < 10:
                self.logger.warning(f"MMS Identify response too short ({len(response)} bytes)")
                if fuzz_data_logger:
                    fuzz_data_logger.log_info("MMSMonitor: Invalid Identify response")
                if not response:
                    # Peer closed the connection: never reuse this socket.
                    self.connected = False
                return False
            if not self._is_data_reply(response, identify_packet):
                # COTP DR / ER or a reflected probe: the session is unusable.
                self.logger.warning(
                    f"MMS Identify reply is not a COTP DT data frame: {response[:16].hex()}"
                )
                if fuzz_data_logger:
                    fuzz_data_logger.log_info("MMSMonitor: Identify reply is not an MMS answer")
                self.connected = False
                return False

            # Store baseline on first success
            if not self.baseline_established:
                self.baseline = ProtocolBaseline(
                    raw_response=response,
                    parsed_fields={
                        "response_size": len(response),
                        # MMS responses are complex ASN.1 structures
                        # Store raw for now, parsing can be added later
                    },
                )
                self.baseline_established = True
                self.logger.display(f"MMS baseline established (response size: {len(response)})")
                if fuzz_data_logger:
                    fuzz_data_logger.log_info(
                        f"MMSMonitor: Baseline established (response size: {len(response)})"
                    )

            self.logger.debug("MMS Identify successful")
            self._set_probe_evidence("ok")
            return True

        except socket.timeout as e:
            self._set_probe_evidence_from_error(e)
            self.logger.warning(f"MMS Identify request timeout ({self.timeout}s)")
            if fuzz_data_logger:
                fuzz_data_logger.log_info("MMSMonitor: Identify request timeout")
            self.connected = False
            return False

        except Exception as e:
            self._set_probe_evidence_from_error(e)
            self.logger.warning(f"MMS error: {e}")
            if fuzz_data_logger:
                fuzz_data_logger.log_info(f"MMSMonitor: Error - {e}")
            self.connected = False
            return False

    def _identify_roundtrip(self):
        """Send an MMS Identify request on the current session.

        Returns:
            (sent packet, reply bytes); the reply is b"" if the peer closed.
        """
        identify_packet = self._build_identify_packet()
        sock = self.socket
        if sock is None:
            raise ConnectionError("MMS monitor socket is not connected")
        self.logger.debug("Sending MMS Identify request")
        sock.send(identify_packet)

        sock.settimeout(self.timeout)
        response = sock.recv(512)
        self.logger.debug(f"Received MMS Identify response ({len(response)} bytes)")
        return identify_packet, response

    def close(self):
        """Close the MMS connection."""
        if self.socket:
            try:
                self.socket.close()
            except Exception as e:
                self.logger.debug(f"Socket close error: {e}")
            self.socket = None
            self.connected = False


class MQTTMonitor(ProtocolMonitor):
    """
    MQTT broker health monitor using CONNECT/CONNACK.

    Sends minimal MQTT CONNECT packets and verifies CONNACK responses to
    ensure the MQTT broker is responsive. Uses anonymous connections with
    clean session for lightweight health checking.

    Protocol Details:
    - CONNECT: Minimal packet with client ID, clean session flag
    - CONNACK: 4 bytes (type, length, flags, reason_code)
    - reason_code 0 = success, other values indicate errors

    Args:
        host: Target hostname or IP
        port: Target port (default: 1883)
        timeout: Connection/receive timeout in seconds (default: 2)
        check_interval: Check every N test cases (default: 10)
        retry_count: Number of retries before failure (default: 2)
        failure_threshold: Consecutive failures before reporting down (default: 2)

    Returns:
        True if broker responds with successful CONNACK, False otherwise
    """

    def __init__(
        self,
        host: str,
        port: int = 1883,
        timeout: float = 2.0,
        check_interval: int = 10,
        retry_count: int = 2,
        failure_threshold: int = 2,
    ):
        super().__init__(
            host=host,
            port=port,
            timeout=timeout,
            check_interval=check_interval,
            retry_count=retry_count,
            failure_threshold=failure_threshold,
        )

    def _create_connect_packet(self, client_id: str = "monitor") -> bytes:
        """Create minimal MQTT CONNECT packet (v3.1.1)."""
        client_id_bytes = client_id.encode("utf-8")

        variable_header = (
            b"\x00\x04MQTT"  # Protocol name
            b"\x04"  # Protocol level (3.1.1)
            b"\x02"  # Connect flags (clean session only)
            b"\x00\x0a"  # Keepalive: 10 seconds
        )

        payload = struct.pack(">H", len(client_id_bytes)) + client_id_bytes

        remaining_length = len(variable_header) + len(payload)
        return bytes([0x10, remaining_length]) + variable_header + payload

    def _check_alive_once(self, fuzz_data_logger=None) -> bool:
        """Single health check: CONNECT + wait for CONNACK."""
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            self.logger.debug(f"Connecting to MQTT broker {self.host}:{self.port}")
            sock.connect((self.host, self.port))
            # Connect succeeded: any failure from here on is UNRESPONSIVE-class
            # (reachable but not answering), not DEAD.
            self._set_probe_evidence("timeout")

            # Send CONNECT with unique client ID
            client_id = f"mon-{int(time.time())}"
            connect_packet = self._create_connect_packet(client_id)
            self.logger.debug(f"Sending CONNECT packet (client_id={client_id})")
            sock.send(connect_packet)

            # Wait for CONNACK (4 bytes: type, length, flags, reason_code)
            response = sock.recv(4)
            self.logger.debug(f"Received: {response.hex() if response else 'empty'}")
            if response:
                self._set_probe_evidence("bad-reply")

            if len(response) < 4:
                self.logger.warning(f"MQTT short response ({len(response)} bytes, expected 4)")
                if fuzz_data_logger:
                    fuzz_data_logger.log_info(
                        f"MQTTMonitor: Short response ({len(response)} bytes)"
                    )
                return False

            packet_type = response[0]
            reason_code = response[3]

            # CONNACK = 0x20, reason_code 0 = success
            if packet_type != 0x20:
                self.logger.warning(f"MQTT expected CONNACK (0x20), got {packet_type:#04x}")
                if fuzz_data_logger:
                    fuzz_data_logger.log_info(
                        f"MQTTMonitor: Expected CONNACK (0x20), got {packet_type:#04x}"
                    )
                return False  # evidence stays "bad-reply"

            # Store baseline on first success
            if not self.baseline_established:
                self.baseline = ProtocolBaseline(
                    raw_response=response,
                    parsed_fields={
                        "packet_type": packet_type,
                        "reason_code": reason_code,
                        "session_present": bool(response[2] & 0x01),
                    },
                )
                self.baseline_established = True
                self.logger.display(f"MQTT baseline established (reason_code={reason_code})")
                if fuzz_data_logger:
                    fuzz_data_logger.log_info(
                        f"MQTTMonitor: Baseline established (reason_code={reason_code})"
                    )
                self._set_probe_evidence("ok")
                return True

            # Compare with baseline (reason code should match)
            if self.baseline is None:
                return False
            baseline_reason = self.baseline.get_field("reason_code")
            if response[3] != baseline_reason:
                self.logger.warning(
                    f"MQTT response changed: reason_code {baseline_reason} -> {response[3]}"
                )
                if fuzz_data_logger:
                    fuzz_data_logger.log_info(
                        f"MQTTMonitor: Response changed: reason_code "
                        f"{baseline_reason} -> {response[3]}"
                    )
                return False  # "bad-reply"

            self.logger.debug(f"CONNACK received successfully (reason_code={reason_code})")
            self._set_probe_evidence("ok")
            return True

        except ConnectionRefusedError:
            self._set_probe_evidence("refused")
            self.logger.warning(f"MQTT connection refused {self.host}:{self.port} (process gone?)")
            if fuzz_data_logger:
                fuzz_data_logger.log_info("MQTTMonitor: Connection refused")
            return False
        except ConnectionResetError:
            self._set_probe_evidence("reset")
            self.logger.warning("MQTT connection reset during probe (crash in progress?)")
            if fuzz_data_logger:
                fuzz_data_logger.log_info("MQTTMonitor: Connection reset")
            return False
        except socket.timeout:
            self._set_probe_evidence("timeout")
            self.logger.warning(f"MQTT timeout waiting for CONNACK ({self.timeout}s)")
            if fuzz_data_logger:
                fuzz_data_logger.log_info("MQTTMonitor: Timeout waiting for CONNACK")
            return False
        except Exception as e:
            # Connect-stage errors that indicate a closed port map to DEAD;
            # everything else stays UNRESPONSIVE-class.
            if isinstance(e, OSError) and e.errno in (errno.ECONNREFUSED, errno.ECONNRESET):
                self._set_probe_evidence("refused" if e.errno == errno.ECONNREFUSED else "reset")
            else:
                self._set_probe_evidence("unknown")
            self.logger.warning(f"MQTT error: {e}")
            if fuzz_data_logger:
                fuzz_data_logger.log_info(f"MQTTMonitor: Error - {str(e)}")
            return False
        finally:
            if sock:
                try:
                    # Send DISCONNECT before closing (0xE0 0x00)
                    sock.send(b"\xe0\x00")
                except (OSError, AttributeError) as e:
                    self.logger.debug(f"MQTT DISCONNECT send error: {e}")
                try:
                    sock.close()
                except (OSError, AttributeError) as e:
                    self.logger.debug(f"Socket close error: {e}")


class ModbusRTUMonitor(ProtocolMonitor):
    """
    Monitor for Modbus RTU protocol over serial or RTU-over-TCP.

    Sends a Modbus RTU Read Holding Registers request (FC 0x03) and verifies
    a valid response comes back within timeout. Works over serial connections
    (RS-232/RS-485) or RTU-over-TCP (raw RTU frames over a TCP socket).

    The health check opens a fresh connection each time to avoid interfering
    with the fuzzing session's own connection.

    Args:
        port: Serial device path (e.g., '/dev/ttyUSB0') or TCP host for RTU-over-TCP
        slave_address: Modbus slave address to query (1-247)
        transport: 'serial' for RS-232/RS-485 or 'tcp' for RTU-over-TCP
        tcp_port: TCP port number (only used when transport='tcp')
        baudrate: Serial baud rate (only used when transport='serial')
        bytesize: Serial data bits (only used when transport='serial')
        parity: Serial parity (only used when transport='serial')
        stopbits: Serial stop bits (only used when transport='serial')
        timeout: Read timeout in seconds
        check_interval: Check every N test cases
        retry_count: Number of retries before failure
        failure_threshold: Consecutive failures before reporting down
    """

    def __init__(
        self,
        port: str,
        slave_address: int = 1,
        transport: str = "serial",
        tcp_port: int = 502,
        baudrate: int = 9600,
        bytesize: int = 8,
        parity: str = "N",
        stopbits: int = 1,
        timeout: float = 1.0,
        check_interval: int = 100,
        retry_count: int = 2,
        failure_threshold: int = 2,
    ):
        # For ProtocolMonitor base class: use tcp_port for TCP, 0 for serial
        monitor_port = tcp_port if transport == "tcp" else 0
        super().__init__(
            host=port,  # serial device path or TCP host
            port=monitor_port,
            timeout=timeout,
            check_interval=check_interval,
            retry_count=retry_count,
            failure_threshold=failure_threshold,
        )

        self.slave_address = slave_address
        self.transport = transport.lower()
        self.tcp_port = tcp_port
        self.baudrate = baudrate
        self.bytesize = bytesize
        self.parity = parity
        self.stopbits = stopbits

        # Baseline tracking for RTU responses
        self.baseline_function_code: Optional[int] = None

    @staticmethod
    def _calculate_crc(data: bytes) -> bytes:
        """Calculate Modbus RTU CRC-16 (polynomial 0xA001)."""
        crc = 0xFFFF
        for byte in data:
            crc ^= byte
            for _ in range(8):
                if crc & 0x0001:
                    crc = (crc >> 1) ^ 0xA001
                else:
                    crc >>= 1
        return bytes([crc & 0xFF, (crc >> 8) & 0xFF])

    def _create_rtu_read_request(self) -> bytes:
        """Create a Modbus RTU Read Holding Registers request with CRC."""
        pdu = struct.pack(
            ">BBHH",
            self.slave_address,  # Slave address
            0x03,  # FC 3: Read Holding Registers
            0x0000,  # Starting address: 0
            0x0001,  # Quantity: 1 register
        )
        crc = self._calculate_crc(pdu)
        return pdu + crc

    def _validate_rtu_response(self, response: bytes) -> bool:
        """Validate the *framing* of a Modbus RTU response.

        Checks minimum length and CRC only. Whether the frame is a normal read
        or a legal Modbus exception (FC + 0x80) is a liveness question decided by
        the caller -- a CRC-valid exception reply still proves the device is
        framing correctly and answering, i.e. alive.

        Returns:
            True if response is a CRC-valid Modbus RTU frame (normal or exception).
        """
        # Minimum RTU response: slave(1) + FC(1) + byte_count(1) + data(2) + CRC(2) = 7
        if len(response) < 5:
            return False

        # Verify CRC on full frame
        frame_data = response[:-2]
        expected_crc = self._calculate_crc(frame_data)
        actual_crc = response[-2:]
        if expected_crc != actual_crc:
            # A frame whose CRC does not match is not a valid Modbus RTU reply --
            # it is line noise, a fragment, or a corrupted response from a target
            # that is no longer framing correctly. Accepting it as proof of a
            # healthy device (and, worse, storing it as the baseline) hides
            # exactly the malformed-output failure mode fuzzing is looking for.
            self.logger.warning(
                f"Modbus RTU CRC mismatch: expected {expected_crc.hex()}, got {actual_crc.hex()}"
            )
            return False

        return True

    def _rtu_reply_matches_probe(self, response: bytes) -> bool:
        """True if a CRC-valid frame is a reply to our FC 3 probe.

        An echo of the request (loopback, reflector, half-duplex adapter that
        hears its own transmission) is CRC-valid and carries our slave address
        and FC 3. A real reply comes from the probed slave and has the reply
        shape: FC 3 + byte count + data + CRC, or FC|0x80 + code + CRC.
        """
        if response == self._create_rtu_read_request():
            return False
        if response[0] != self.slave_address:
            return False
        function_code = response[1]
        if function_code == 0x03:
            byte_count = response[2]
            return byte_count > 0 and len(response) == 5 + byte_count
        if function_code >= 0x80:
            return len(response) == 5
        return True

    def _check_alive_serial(self, fuzz_data_logger=None) -> bool:
        """Health check over serial connection."""
        import serial as pyserial

        ser = None
        try:
            ser = pyserial.Serial(
                port=self.host,  # serial device path stored in self.host
                baudrate=self.baudrate,
                bytesize=self.bytesize,
                parity=self.parity,
                stopbits=self.stopbits,
                timeout=self.timeout,
            )

            request = self._create_rtu_read_request()
            self.logger.debug(f"Sending RTU read request: {request.hex()}")
            ser.write(request)
            ser.flush()

            # Wait for response -- RTU response for FC 0x03 reading 1 register:
            # slave(1) + FC(1) + byte_count(1) + data(2) + CRC(2) = 7 bytes
            # Read up to 256 bytes to handle any response size
            response = ser.read(256)
            self.logger.debug(
                f"Received {len(response)} bytes: {response.hex() if response else 'empty'}"
            )

            if not response:
                self.logger.warning("No response from RTU device")
                if fuzz_data_logger:
                    fuzz_data_logger.log_info("ModbusRTUMonitor: No serial response")
                return False

            return self._process_response(response, fuzz_data_logger)

        except pyserial.SerialException as e:
            self.logger.warning(f"Serial error: {e}")
            if fuzz_data_logger:
                fuzz_data_logger.log_info(f"ModbusRTUMonitor: Serial error - {e}")
            return False
        except Exception as e:
            self.logger.warning(f"RTU monitor error: {e}")
            if fuzz_data_logger:
                fuzz_data_logger.log_info(f"ModbusRTUMonitor: Error - {e}")
            return False
        finally:
            if ser is not None:
                try:
                    ser.close()
                except Exception as e:
                    self.logger.debug(f"Serial close error: {e}")

    def _check_alive_tcp(self, fuzz_data_logger=None) -> bool:
        """Health check over RTU-over-TCP connection."""
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            self.logger.debug(f"Connecting to RTU-over-TCP {self.host}:{self.tcp_port}")
            sock.connect((self.host, self.tcp_port))

            request = self._create_rtu_read_request()
            self.logger.debug(f"Sending RTU read request: {request.hex()}")
            sock.send(request)

            response = sock.recv(256)
            self.logger.debug(
                f"Received {len(response)} bytes: {response.hex() if response else 'empty'}"
            )

            if not response:
                self.logger.warning("No response from RTU-over-TCP target")
                if fuzz_data_logger:
                    fuzz_data_logger.log_info("ModbusRTUMonitor: No TCP response")
                return False

            return self._process_response(response, fuzz_data_logger)

        except socket.timeout:
            self.logger.warning(f"RTU-over-TCP timeout ({self.timeout}s)")
            if fuzz_data_logger:
                fuzz_data_logger.log_info("ModbusRTUMonitor: TCP timeout")
            return False
        except Exception as e:
            self.logger.warning(f"RTU-over-TCP error: {e}")
            if fuzz_data_logger:
                fuzz_data_logger.log_info(f"ModbusRTUMonitor: TCP error - {e}")
            return False
        finally:
            if sock is not None:
                try:
                    sock.close()
                except (OSError, AttributeError) as e:
                    self.logger.debug(f"Socket close error: {e}")

    def _process_response(self, response: bytes, fuzz_data_logger=None) -> bool:
        """Process and validate a Modbus RTU response, updating baseline."""
        if not self._validate_rtu_response(response):
            if fuzz_data_logger:
                fuzz_data_logger.log_fail(
                    f"ModbusRTUMonitor: Invalid RTU response ({len(response)} bytes)"
                )
            return False

        if not self._rtu_reply_matches_probe(response):
            self.logger.warning(
                f"Modbus RTU reply does not match the probe (echo or foreign frame): "
                f"{response[:16].hex()}"
            )
            if fuzz_data_logger:
                fuzz_data_logger.log_fail(
                    "ModbusRTUMonitor: reply does not match the probe (echo or foreign frame)"
                )
            return False

        function_code = response[1]

        # Legal Modbus exception reply (FC | 0x80) with a valid CRC -- the device
        # is still framing correctly and answering, so it is alive. Do not store
        # it as baseline and do not drift-compare it (that conflates liveness with
        # content drift and would score a live target as a crash).
        if function_code >= 0x80:
            self.logger.debug(f"Modbus RTU exception reply (FC=0x{function_code:02x}) -- alive")
            if fuzz_data_logger:
                fuzz_data_logger.log_info(
                    f"ModbusRTUMonitor: exception reply FC=0x{function_code:02x} -- target alive"
                )
            return True

        # Store baseline on first success
        if not self.baseline_established:
            self.baseline = ProtocolBaseline(
                raw_response=response,
                parsed_fields={
                    "function_code": function_code,
                    "slave_address": response[0],
                },
            )
            self.baseline_function_code = function_code
            self.baseline_established = True
            self.logger.display(
                f"Modbus RTU baseline established (slave={response[0]}, FC=0x{function_code:02x})"
            )
            if fuzz_data_logger:
                fuzz_data_logger.log_info(
                    f"ModbusRTUMonitor: Baseline established "
                    f"(slave={response[0]}, FC=0x{function_code:02x})"
                )
            return True

        # Compare against baseline
        if self.baseline_function_code is not None and function_code != self.baseline_function_code:
            if fuzz_data_logger:
                fuzz_data_logger.log_fail(
                    f"ModbusRTUMonitor: FC changed "
                    f"(expected 0x{self.baseline_function_code:02x}, "
                    f"got 0x{function_code:02x})"
                )
            return False

        return True

    def _check_alive_once(self, fuzz_data_logger=None) -> bool:
        """Single attempt to check if Modbus RTU device is responsive."""
        if self.transport == "tcp":
            return self._check_alive_tcp(fuzz_data_logger)
        return self._check_alive_serial(fuzz_data_logger)


class BACnetMonitor(ProtocolMonitor):
    """
    BACnet/IP liveness monitor (UDP 47808).

    BACnet/IP is connectionless UDP, so a TCP connect (SocketHealthMonitor) can
    never succeed against a real device - using it for preflight makes the fuzzer
    abort every run with "Target unreachable", and a bare UDP ``connect`` proves
    nothing because the kernel returns immediately without a packet exchange. This
    monitor instead sends a real BACnet Who-Is and treats a BVLC reply (the I-Am)
    as proof of life.

    Probe:
      * BVLC 0x81 + Original-Broadcast-NPDU (0x0b), NPDU with global-broadcast
        destination, unconfirmed Who-Is (APDU 0x10, service 0x08) - the canonical
        "all devices" Who-Is that essentially every BACnet stack answers with an
        I-Am, even when addressed unicast to a single device.

    Liveness decision (tuned to avoid false negatives on quiet UDP devices):
      * any BVLC reply (first byte 0x81, e.g. an I-Am ``81 0a ...``) -> alive
      * any other datagram reply (something is bound to the port)    -> alive
      * ICMP port unreachable (ConnectionRefused - the BACnet socket is gone)
                                                                      -> down
      * silent timeout (no reply, no ICMP error) -> no evidence of life, counted
        as a failed probe. A crash is only declared after failure_threshold
        consecutive failed rounds, so a device that is merely quiet for one round
        is not killed, but one that has gone permanently silent (hung, or
        firewalled after a crash so no ICMP arrives) is no longer called healthy.

    Args:
        host: Target hostname or IP
        port: Target UDP port (default: 47808)
        timeout: Socket timeout in seconds (default: 2)
        check_interval: Check every N test cases (default: 10)
        retry_count: Number of retries before failure (default: 2)
        failure_threshold: Consecutive failures before reporting down (default: 2)
    """

    # BVLC type byte for BACnet/IP.
    BVLC_TYPE_BACNET_IP = 0x81

    def __init__(
        self,
        host: str,
        port: int = 47808,
        timeout: int = 2,
        check_interval: int = 10,
        retry_count: int = 2,
        failure_threshold: int = 2,
    ):
        super().__init__(
            host=host,
            port=int(port),
            timeout=float(timeout),
            check_interval=check_interval,
            retry_count=retry_count,
            failure_threshold=failure_threshold,
        )

    def _build_who_is(self) -> bytes:
        """Build a global-broadcast, unbounded Who-Is (all devices).

        Layout:
          BVLC : 81 0b 00 0c   (BACnet/IP, Original-Broadcast-NPDU, len 12)
          NPDU : 01 20 ff ff 00 ff
                 (version 1, control=dest-specifier-present, DNET=0xFFFF global
                  broadcast, DLEN=0, hop-count=255)
          APDU : 10 08         (unconfirmed-request, Who-Is service choice)
        """
        return bytes(
            [
                0x81,
                0x0B,
                0x00,
                0x0C,
                0x01,
                0x20,
                0xFF,
                0xFF,
                0x00,
                0xFF,
                0x10,
                0x08,
            ]
        )

    def _check_alive_once(self, fuzz_data_logger=None) -> bool:
        """Send a Who-Is over UDP; a BVLC reply (I-Am) means alive."""
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)
            # Devices answer a broadcast Who-Is with an I-Am to UDP <port>, not to
            # our source port: listen on the BACnet port when it is free.
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(("", self.port))
            except OSError as e:
                self.logger.debug(f"BACnet probe cannot bind port {self.port}: {e}")
            # connect() (not sendto) so the kernel surfaces an ICMP port-unreachable
            # as ConnectionRefusedError on recv. An unconnected UDP socket silently
            # drops that ICMP error, which would make a crashed device look merely
            # quiet (timeout) and defeat crash detection.
            self.logger.debug(f"Sending BACnet Who-Is to {self.host}:{self.port}/udp")
            sock.connect((self.host, self.port))
            probe = self._build_who_is()
            sock.send(probe)

            try:
                response = sock.recv(1500)
                # Bound to the target port and connected to a local host that is
                # gone, the kernel loops our own Who-Is back to this socket (BVLC
                # type 0x81, so it would pass for an I-Am). A reply identical to
                # the probe is that echo, never evidence of life: keep waiting
                # for a real reply until the timeout.
                while response == probe:
                    self.logger.debug("BACnet probe echoed to own socket - ignoring")
                    response = sock.recv(1500)
            except TimeoutError:
                # No datagram and no ICMP error: nothing came back, so there is NO
                # evidence of life. Report a failed probe instead of claiming
                # health; base's streak logic still needs failure_threshold
                # consecutive failed rounds before this becomes a crash.
                self.logger.warning("BACnet Who-Is timed out - no reply (no evidence of life)")
                self._set_probe_evidence("timeout")
                if fuzz_data_logger:
                    fuzz_data_logger.log_info(
                        "BACnetMonitor: no reply within timeout - no evidence of life"
                    )
                return False

            if not self._is_valid_bvlc(response):
                # Some datagram came back, but it is not BACnet/IP: a wrong
                # service (or garbage) on the port is no evidence the device lives.
                self.logger.warning(
                    f"BACnet non-BVLC/malformed reply ({len(response)} bytes): {response[:8].hex()}"
                )
                if fuzz_data_logger:
                    fuzz_data_logger.log_info(
                        f"BACnetMonitor: invalid BVLC reply ({len(response)} bytes)"
                    )
                self._set_probe_evidence("bad-reply")
                return False

            self.logger.debug(f"BACnet BVLC reply ({len(response)} bytes): {response[:8].hex()}")
            if not self.baseline_established:
                self.baseline = ProtocolBaseline(
                    raw_response=response,
                    parsed_fields={
                        "bvlc_type": response[0],
                        "bvlc_function": response[1],
                        "is_i_am": self._looks_like_i_am(response),
                    },
                )
                self.baseline_response = response
                self.baseline_established = True
                self.logger.display(f"BACnet baseline established: {response[:8].hex()}")
            if fuzz_data_logger:
                fuzz_data_logger.log_info(
                    f"BACnetMonitor: BVLC reply received ({len(response)} bytes)"
                )
            self._set_probe_evidence("ok")
            return True

        except ConnectionRefusedError as e:
            # ICMP port unreachable: the BACnet socket is gone -> real down signal.
            self.logger.warning(f"BACnet UDP port unreachable: {e}")
            self._set_probe_evidence("refused")
            if fuzz_data_logger:
                fuzz_data_logger.log_info(f"BACnet UDP port unreachable - {e}")
            return False
        except OSError as e:
            self.logger.warning(f"BACnet probe socket error: {e}")
            self._set_probe_evidence_from_error(e)
            if fuzz_data_logger:
                fuzz_data_logger.log_info(f"BACnet probe socket error - {e}")
            return False
        finally:
            if sock:
                try:
                    sock.close()
                except (OSError, AttributeError) as e:
                    self.logger.debug(f"Socket close error: {e}")

    # BVLC functions whose payload is an NPDU (and so an APDU): Original-Unicast,
    # Original-Broadcast, Forwarded-NPDU (10-byte B/IP address prefix).
    _NPDU_FUNCTIONS = (0x0A, 0x0B)
    _FORWARDED_NPDU = 0x04

    @classmethod
    def _is_valid_bvlc(cls, response: bytes) -> bool:
        """Validate BVLC framing: type 0x81, length field == datagram size, and an
        NPDU (version 0x01) for NPDU-carrying functions."""
        if len(response) < 4 or response[0] != cls.BVLC_TYPE_BACNET_IP:
            return False
        if int.from_bytes(response[2:4], "big") != len(response):
            return False
        function = response[1]
        if function in cls._NPDU_FUNCTIONS:
            npdu = 4
        elif function == cls._FORWARDED_NPDU:
            npdu = 10
        else:
            return True  # BVLC-Result, register-FDT etc.: no APDU expected
        return len(response) > npdu + 1 and response[npdu] == 0x01

    @staticmethod
    def _looks_like_i_am(response: bytes) -> bool:
        """Best-effort check that a BVLC reply carries an unconfirmed I-Am.

        Scans for the unconfirmed-request APDU (0x10) immediately followed by the
        I-Am service choice (0x00) after the BVLC/NPDU headers. Used only for
        richer logging/baseline metadata - liveness itself only needs a BVLC byte.
        """
        if len(response) < 6 or response[0] != BACnetMonitor.BVLC_TYPE_BACNET_IP:
            return False
        # Search a small window past the fixed BVLC header for the APDU marker.
        for i in range(4, min(len(response) - 1, 12)):
            if response[i] == 0x10 and response[i + 1] == 0x00:
                return True
        return False

    def pre_send(self, target=None, fuzz_data_logger=None, session=None):
        return self._check_alive(fuzz_data_logger)

    def post_send(self, target=None, fuzz_data_logger=None, session=None):
        return self._check_alive(fuzz_data_logger)


__all__ = [
    "IEC104States",
    "ModbusMonitor",
    "ModbusRTUMonitor",
    "IEC104Monitor",
    "MMSMonitor",
    "MQTTMonitor",
    "OPCUAMonitor",
    "BACnetMonitor",
]
