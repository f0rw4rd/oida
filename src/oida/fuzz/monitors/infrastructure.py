"""Infrastructure protocol monitors for fuzzing (DHCP, TFTP)."""

import socket
import struct
from typing import Optional

from oida.fuzz.monitors.base import ProtocolMonitor

# Module-level stdlib logger removed in §−1 cosmetic sweep; helpers
# now use self.logger (the NXC-style ICSLogger provided by ProtocolMonitor).


class DHCPDiscoverMonitor(ProtocolMonitor):
    """
    DHCP Discover Monitor that sends DHCP DISCOVER and validates OFFER responses.

    Validates that the DHCP server responds with OFFER messages.

    Args:
        host: Target hostname or IP
        port: Target port (default: 67)
        timeout: Request timeout in seconds (default: 2)
        check_interval: Check every N test cases (default: 1)
        retry_count: Number of retries before failure (default: 2)
        failure_threshold: Consecutive failures before reporting down (default: 2)
    """

    def __init__(
        self,
        host: str,
        port: int = 67,
        timeout: int = 2,
        check_interval: int = 1,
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

    _XID = 0x12345678
    _CLIENT_PORT = 68

    def _create_dhcp_discover(self) -> bytes:
        """Create a DHCP DISCOVER packet"""
        # DHCP DISCOVER message (simplified)
        message = bytearray()

        # Message type (BOOTREQUEST)
        message.append(0x01)
        # Hardware type (Ethernet)
        message.append(0x01)
        # Hardware address length
        message.append(0x06)
        # Hops
        message.append(0x00)
        # Transaction ID (random)
        message.extend(struct.pack(">I", self._XID))
        # Seconds elapsed
        message.extend(struct.pack(">H", 0))
        # Flags
        # Broadcast flag CLEARED: with it set the server answers to
        # 255.255.255.255:68, which a probe on an ephemeral port never sees.
        message.extend(struct.pack(">H", 0x0000))
        # Client IP (0.0.0.0)
        message.extend(b"\x00" * 4)
        # Your IP (0.0.0.0)
        message.extend(b"\x00" * 4)
        # Server IP (0.0.0.0)
        message.extend(b"\x00" * 4)
        # Gateway IP (0.0.0.0)
        message.extend(b"\x00" * 4)
        # Client hardware address (MAC)
        message.extend(b"\x00\x11\x22\x33\x44\x55")
        # Client hardware address padding
        message.extend(b"\x00" * 10)
        # Server hostname (64 bytes)
        message.extend(b"\x00" * 64)
        # Boot filename (128 bytes)
        message.extend(b"\x00" * 128)
        # Magic cookie
        message.extend(b"\x63\x82\x53\x63")

        # DHCP options
        # Option 53: DHCP Message Type (DISCOVER = 1)
        message.extend(b"\x35\x01\x01")
        # Option 255: End
        message.extend(b"\xff")

        return bytes(message)

    def _send_discover(self) -> Optional[bytes]:
        """Send DHCP DISCOVER and get response"""
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

            # Replies go to the client port (68). Prefer it; fall back to an
            # ephemeral port when unprivileged/in use (reply may then be missed).
            try:
                sock.bind(("0.0.0.0", self._CLIENT_PORT))
            except OSError:
                sock.bind(("0.0.0.0", 0))

            discover = self._create_dhcp_discover()
            # connect() so an ICMP port-unreachable surfaces as ConnectionRefusedError
            # and only the probed server's datagrams are accepted.
            sock.connect((self.host, self.port))
            sock.send(discover)

            # Wait for DHCP OFFER response
            return sock.recv(1024)

        except Exception as e:
            self.logger.debug(f"DHCP probe socket send/recv failed: {e}")
            self._set_probe_evidence_from_error(e)
            return None
        finally:
            if sock:
                try:
                    sock.close()
                except Exception as e:
                    self.logger.debug(f"sock.close(): {e}")

    def _is_valid_offer(self, response: bytes) -> bool:
        """BOOTREPLY with our xid, the DHCP magic cookie and option 53 == OFFER (2)."""
        if len(response) < 241 or response[0] != 0x02:
            return False
        if struct.unpack(">I", response[4:8])[0] != self._XID:
            return False
        if response[236:240] != b"\x63\x82\x53\x63":
            return False
        pos = 240
        while pos < len(response):
            code = response[pos]
            if code == 255:
                break
            if code == 0:
                pos += 1
                continue
            if pos + 1 >= len(response):
                break
            length = response[pos + 1]
            if code == 53:
                return length == 1 and pos + 2 < len(response) and response[pos + 2] == 2
            pos += 2 + length
        return False

    def _check_alive_once(self, fuzz_data_logger=None) -> bool:
        """Single attempt to check if DHCP service is responding correctly"""
        response = self._send_discover()

        if response is None:
            # _send_discover recorded why (refused/reset/timeout/unknown).
            if fuzz_data_logger:
                fuzz_data_logger.log_info("DHCPDiscoverMonitor: Failed to get DHCP OFFER")
            return False

        if not self._is_valid_offer(response):
            self._set_probe_evidence("bad-reply")
            if fuzz_data_logger:
                fuzz_data_logger.log_info("DHCPDiscoverMonitor: reply is not a matching DHCP OFFER")
            return False
        self._set_probe_evidence("ok")

        # Store baseline on first successful request
        if not self.baseline_established:
            self.baseline_established = True
            if fuzz_data_logger:
                fuzz_data_logger.log_info(
                    "DHCPDiscoverMonitor: Stored baseline (DHCP OFFER received)"
                )

        return True


class TFTPReadMonitor(ProtocolMonitor):
    """
    TFTP Read Monitor that sends read requests and validates responses.

    Sends RRQ (Read Request) for a test file and validates response.

    Args:
        host: Target hostname or IP
        port: Target port (default: 69)
        timeout: Request timeout in seconds (default: 2)
        check_interval: Check every N test cases (default: 1)
        retry_count: Number of retries before failure (default: 2)
        failure_threshold: Consecutive failures before reporting down (default: 2)
    """

    def __init__(
        self,
        host: str,
        port: int = 69,
        timeout: int = 2,
        check_interval: int = 1,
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

    def _create_tftp_rrq(self) -> bytes:
        """Create a TFTP Read Request (RRQ) packet"""
        # Opcode: RRQ (1)
        rrq = struct.pack(">H", 1)
        # Filename
        rrq += b"test.txt\x00"
        # Mode: octet
        rrq += b"octet\x00"

        return rrq

    def _send_rrq(self) -> Optional[bytes]:
        """Send TFTP RRQ and get response"""
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)

            rrq = self._create_tftp_rrq()
            sock.sendto(rrq, (self.host, self.port))

            # Wait for response (DATA or ERROR)
            response, _ = sock.recvfrom(516)

            return response

        except Exception as e:
            self.logger.debug(f"TFTP RRQ probe socket send/recv failed: {e}")
            return None
        finally:
            if sock:
                try:
                    sock.close()
                except Exception as e:
                    self.logger.debug(f"sock.close(): {e}")

    def _check_alive_once(self, fuzz_data_logger=None) -> bool:
        """Single attempt to check if TFTP service is responding correctly"""
        response = self._send_rrq()

        if response is None or len(response) < 4:
            if fuzz_data_logger:
                fuzz_data_logger.log_info("TFTPReadMonitor: Failed to get TFTP response")
            return False

        # Validate TFTP response (should be DATA (3) or ERROR (5))
        opcode = struct.unpack(">H", response[:2])[0]
        if opcode not in [3, 5]:
            if fuzz_data_logger:
                fuzz_data_logger.log_info(f"TFTPReadMonitor: Invalid opcode {opcode}")
            return False

        # Store baseline on first successful request
        if not self.baseline_established:
            self.baseline_established = True
            if fuzz_data_logger:
                fuzz_data_logger.log_info(
                    "TFTPReadMonitor: Stored baseline (TFTP response received)"
                )

        return True


__all__ = ["DHCPDiscoverMonitor", "TFTPReadMonitor"]
