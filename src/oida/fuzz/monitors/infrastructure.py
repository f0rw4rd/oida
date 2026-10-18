"""Infrastructure protocol monitors for fuzzing (DHCP, TFTP)."""

import socket
import struct
from typing import Optional

from oida.fuzz.monitors.base import ProtocolMonitor

# Module-level stdlib logger removed in §−1 cosmetic sweep; helpers
# now use self.logger (the NXC-style ICSLogger provided by ProtocolMonitor).


class _ProbeUnavailable(Exception):
    """The probe cannot run here (client port unavailable); no verdict."""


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
        self._unavailable_logged = False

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

    def _is_v6(self) -> bool:
        """DHCPv6 probe: server port 547 or an IPv6 literal target."""
        return self.port == 547 or ":" in str(self.host)

    def _create_dhcpv6_solicit(self) -> bytes:
        """Create a minimal DHCPv6 SOLICIT (RFC 8415 8, 21.2, 21.9)."""
        msg = bytes([1]) + self._V6_XID
        # Option 1: Client Identifier, DUID-LL (type 3), hw type 1, MAC
        duid = struct.pack(">HH", 3, 1) + b"\x00\x11\x22\x33\x44\x55"
        msg += struct.pack(">HH", 1, len(duid)) + duid
        # Option 8: Elapsed Time (required in SOLICIT)
        msg += struct.pack(">HHH", 8, 2, 0)
        return msg

    _V6_XID = b"\x12\x34\x56"

    def _send_discover(self) -> Optional[bytes]:
        """Send DHCP DISCOVER (or DHCPv6 SOLICIT) and get response.

        Raises _ProbeUnavailable when the client port cannot be bound: the
        server answers that port, so no verdict about the target is possible.
        """
        sock = None
        v6 = self._is_v6()
        try:
            sock = socket.socket(
                socket.AF_INET6 if ":" in str(self.host) else socket.AF_INET, socket.SOCK_DGRAM
            )
            sock.settimeout(self.timeout)
            if not v6:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

            # RFC 2131 4.1 / RFC 8415 7.2: servers send the reply to the client
            # port (68 / 546), not to the request's source port, so the probe
            # must own that port to see it. No ephemeral fallback: it can never
            # receive a reply.
            client_port = 546 if v6 else 68
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(("::" if ":" in str(self.host) else "0.0.0.0", client_port))
            except OSError as e:
                raise _ProbeUnavailable(f"cannot bind client port {client_port}: {e}") from e

            request = self._create_dhcpv6_solicit() if v6 else self._create_dhcp_discover()
            # connect() so an ICMP port-unreachable surfaces as ConnectionRefusedError
            # and only the probed server's datagrams are accepted.
            sock.connect((self.host, self.port))
            sock.send(request)

            # Wait for DHCP OFFER / ADVERTISE response
            return sock.recv(1024)

        except _ProbeUnavailable:
            raise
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
        try:
            response = self._send_discover()
        except _ProbeUnavailable as e:
            # Inconclusive, not a target failure: do not count it as down and
            # do not establish a baseline.
            if not self._unavailable_logged:
                self._unavailable_logged = True
                self.logger.warning(f"DHCPDiscoverMonitor disabled: {e}")
            return True

        v6 = self._is_v6()
        if response is None:
            # _send_discover recorded why (refused/reset/timeout/unknown).
            if fuzz_data_logger:
                fuzz_data_logger.log_info("DHCPDiscoverMonitor: Failed to get DHCP OFFER")
            return False

        if v6:
            # ADVERTISE (2) echoing our transaction id
            valid = len(response) >= 4 and response[0] == 2 and response[1:4] == self._V6_XID
        else:
            valid = self._is_valid_offer(response)
        if not valid:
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
