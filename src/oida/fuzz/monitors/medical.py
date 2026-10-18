"""Medical protocol monitors for fuzzing (HL7)."""

import re
import socket
import time
from typing import Optional

from oida.fuzz.monitors.base import ProtocolMonitor


class HL7Monitor(ProtocolMonitor):
    """
    HL7 MLLP Monitor that sends a QRY probe and validates the ACK reply.

    Uses MLLP (Minimal Lower Layer Protocol) framing with:
    - Start: 0x0B (Vertical Tab)
    - End: 0x1C 0x0D (File Separator + Carriage Return)

    Args:
        host: Target hostname or IP
        port: Target port (default: 2575)
        timeout: Request timeout in seconds (default: 5)
        check_interval: Check every N test cases (default: 3)
        retry_count: Number of retries before failure (default: 2)
        failure_threshold: Consecutive failures before reporting down (default: 2)
    """

    # MLLP framing constants
    MLLP_START = b"\x0b"
    MLLP_END = b"\x1c\x0d"

    def __init__(
        self,
        host: str,
        port: int = 2575,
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

        # HL7-specific baseline
        self.baseline_ack_code: Optional[str] = None

    def _create_hl7_ack(self) -> bytes:
        """Create the liveness probe wrapped in MLLP.

        A QRY^A19 (not an ACK): an ACK must not be acknowledged, so a
        conformant listener stays silent on one and the monitor would
        declare a healthy target down.
        """
        timestamp = time.strftime("%Y%m%d%H%M%S")
        msg_id = f"MONITOR{timestamp}"

        hl7_message = (
            f"MSH|^~\\&|MONITOR|MONITOR|TARGET|TARGET|{timestamp}||QRY^A19|{msg_id}|P|2.5\r"
            f"QRD|{timestamp}|R|I|{msg_id}|||1^RD|0^MONITOR|DEM\r"
        )

        return self.MLLP_START + hl7_message.encode("ascii") + self.MLLP_END

    def _send_message(self) -> Optional[bytes]:
        """Send HL7 message and get response"""
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((self.host, self.port))
            # Connected: a failure from here on is UNRESPONSIVE-class.
            self._set_probe_evidence("timeout")

            # Send ACK message
            message = self._create_hl7_ack()
            sock.send(message)

            # Read response (with MLLP framing).
            # Same OOM guard as hl7/utils.py:send_probe - a peer that
            # never sends MLLP_END can't drive us to OOM. Pin the
            # buffer at 16 MiB; fuzz targets that ignore framing
            # (the whole point of this monitor) hit this all the time.
            MAX_HL7_RESPONSE = 16 * 1024 * 1024
            response = b""
            while True:
                try:
                    chunk = sock.recv(1024)
                except socket.timeout:
                    # Peer answered without MLLP_END and kept the socket
                    # open: keep what arrived (as hl7/utils.py does).
                    break
                if not chunk:
                    break
                response += chunk
                # Check for MLLP end marker
                if self.MLLP_END in response:
                    break
                if len(response) > MAX_HL7_RESPONSE:
                    self.logger.debug(
                        f"HL7Monitor: response capped at {MAX_HL7_RESPONSE} bytes "
                        f"(target never sent MLLP_END)"
                    )
                    break

            return response

        except Exception as e:
            self._set_probe_evidence_from_error(e)
            self.logger.debug(f"HL7 send failed: {e}")
            return None
        finally:
            if sock:
                try:
                    sock.close()
                except Exception as e:
                    self.logger.debug(f"Socket close error: {e}")

    def _parse_ack_code(self, response: bytes) -> Optional[str]:
        """Extract ACK code from MSA segment"""
        try:
            # Remove MLLP framing
            if response.startswith(self.MLLP_START):
                response = response[1:]
            if self.MLLP_END in response:
                response = response[: response.index(self.MLLP_END)]

            # Parse HL7 message
            message = response.decode("ascii", errors="ignore")
            for segment in re.split(r"[\r\n]+", message):
                if segment.startswith("MSA|"):
                    fields = segment.split("|")
                    if len(fields) >= 2:
                        return fields[1]  # AA, AE, AR, etc.
            return None
        except Exception as e:
            self.logger.debug(f"HL7 ACK parse failed: {e}")
            return None

    def _store_baseline(self, response: bytes, fuzz_data_logger=None):
        """Store the first response as baseline"""
        self.baseline_ack_code = self._parse_ack_code(response)
        self.baseline_established = True

        if fuzz_data_logger:
            fuzz_data_logger.log_info(
                f"HL7Monitor: Stored baseline response (ACK code={self.baseline_ack_code})"
            )

    def _compare_responses(self, current: bytes, fuzz_data_logger=None) -> bool:
        """Compare current response against baseline"""
        current_ack = self._parse_ack_code(current)

        # Check if we got an ACK response
        if current_ack is None:
            if fuzz_data_logger:
                fuzz_data_logger.log_fail("HL7Monitor: Invalid or missing ACK response")
            return False

        # Check if ACK code changed significantly
        if self.baseline_ack_code and current_ack != self.baseline_ack_code:
            # AA->AE/AR/CR is drift, not a crash: a live server answering AE is
            # alive, and a fuzzed message legitimately flips the code. Log it
            # (mirrors FTP/SMTP/DNS status drift) but do not report the target dead.
            if self.baseline_ack_code == "AA" and current_ack in ["AE", "AR", "CR"]:
                if fuzz_data_logger:
                    fuzz_data_logger.log_info(
                        f"HL7Monitor: ACK code drifted from {self.baseline_ack_code} to "
                        f"{current_ack} (server still answering - alive)"
                    )

        return True

    def _check_alive_once(self, fuzz_data_logger=None) -> bool:
        """Single attempt to check if HL7 service is responding correctly"""
        response = self._send_message()

        if response is None:
            if fuzz_data_logger:
                fuzz_data_logger.log_info("HL7Monitor: Failed to connect to HL7 service")
            return False

        self._set_probe_evidence("bad-reply" if response else "timeout")

        # MLLP start marker is optional: an unframed ACK still proves the
        # service answers; the ACK parse decides validity.
        # Store baseline on first request, only from a real ACK.
        if not self.baseline_established:
            if self._parse_ack_code(response) is None:
                if fuzz_data_logger:
                    fuzz_data_logger.log_info("HL7Monitor: first reply has no ACK, no baseline")
                return False
            self._store_baseline(response, fuzz_data_logger)
            self._set_probe_evidence("ok")
            return True

        # Compare against baseline
        ok = self._compare_responses(response, fuzz_data_logger)
        if ok:
            self._set_probe_evidence("ok")
        return ok


__all__ = ["HL7Monitor"]
