"""
Scapy-based Raw Socket Connection for Protocol Fuzzing

Provides a clean wrapper around Scapy for sending raw IP packets
with boofuzz-generated payloads. Scapy handles all IP layer complexity
(checksums, fragmentation, routing) while boofuzz handles fuzzing logic.
"""

from oida.fuzz.core.connections.errors import aborted
import socket
import struct

from boofuzz import exception as boofuzz_exception

from oida.utils.ics_logger import get_logger


class ScapyRawConnection:
    """
    Connection class that uses Scapy to send raw IP packets
    with boofuzz-generated TCP payloads.

    Architecture:
        Boofuzz -> Generates TCP bytes -> ScapyRawConnection -> Wraps in IP -> Scapy sends

    Benefits:
        - Scapy handles IP checksums automatically
        - Supports both IPv4 and IPv6
        - No manual header construction
        - Auto-detects source IP and routing
        - Battle-tested Scapy code

    Usage:
        conn = ScapyRawConnection(host="192.168.1.100", port=80)
        conn.open()
        conn.send(tcp_packet_bytes)
        conn.close()
    """

    def __init__(self, host: str, port: int = 0, source_ip: str = None, ipv6: bool = False):
        """
        Initialize Scapy raw connection

        Args:
            host: Target IP address (IPv4 or IPv6)
            port: Target port (for logging/info only)
            source_ip: Source IP address (auto-detected if None)
            ipv6: Use IPv6 instead of IPv4
        """
        self.host = host
        self.port = port
        self.source_ip = source_ip
        # An IPv6 literal can only be sent with an IPv6 header.
        self.ipv6 = ipv6 or ":" in host
        self._sock = None
        # Bytes returned by the most recent recv(); tcp_state_integration reads
        # this to follow the peer's TCP flags in raw mode.
        self.last_recv = b""
        # Incremented on every open() so state trackers can see a new session.
        self._connection_id = 0
        self._scapy_initialized = False
        self._log = get_logger("SCAPY", host, port)

    def _init_scapy(self):
        """Lazy initialization of Scapy (import only when needed)"""
        if self._scapy_initialized:
            return

        try:
            from scapy.all import IP, IPv6, TCP, Raw, send, conf

            self.IP = IP
            self.IPv6 = IPv6
            self.TCP = TCP
            self.Raw = Raw
            self.scapy_send = send  # Renamed to avoid shadowing our send() method
            self.conf = conf

            # Disable Scapy verbosity
            self.conf.verb = 0

            # Auto-detect source IP if not specified
            if self.source_ip is None:
                try:
                    # Get best route to destination
                    router = self.conf.route6 if self.ipv6 else self.conf.route
                    route_info = router.route(self.host)
                    self.source_ip = route_info[1]  # Source IP
                    self._log.debug(f"Auto-detected source IP: {self.source_ip}")
                except Exception as e:
                    self._log.warning(f"Could not auto-detect source IP: {e}")
                    self.source_ip = "0.0.0.0" if not self.ipv6 else "::"

            self._scapy_initialized = True
            self._log.display(f"Scapy initialized for {self.info}")

        except ImportError as e:
            raise ImportError(
                "Scapy is required for raw socket mode. Install with: pip install oida-ics[fuzz]"
            ) from e

    def open(self):
        """Open the connection (initialize Scapy)"""
        self._init_scapy()
        self._sock = True  # Mark as open
        self._connection_id += 1
        self.last_recv = b""
        self._log.debug(f"ScapyRawConnection opened: {self.info}")

    def close(self):
        """Close the connection"""
        self._sock = None
        self._log.debug(f"ScapyRawConnection closed: {self.info}")

    def send(self, data: bytes) -> int:
        """
        Send raw packet wrapped in IP header via Scapy

        Args:
            data: Raw TCP/UDP/ICMP packet bytes from boofuzz

        Returns:
            Number of bytes sent (payload size)

        Raises:
            BoofuzzTargetConnectionAborted: If connection not open or send fails
                (the only type boofuzz's session handles; a bare ConnectionError
                would abort the campaign)
        """
        # boofuzz's session only catches its own BoofuzzTargetConnection*
        # exceptions; a builtin ConnectionError/OSError would abort the campaign.
        if not self._sock:
            raise aborted(ConnectionError("Connection not open"))

        try:
            if not self._scapy_initialized:
                self._init_scapy()

            # Ship the fuzzed bytes verbatim as the IP payload with the protocol
            # number set (IPv4 proto=6 / IPv6 nh=6). Re-serializing through
            # TCP() would normalize malformed option lengths and drop trailing
            # bytes. A bare Raw payload would leave proto=0 (IPv6 nh=59), and
            # the target would drop every packet at IP demux.
            if self.ipv6:
                l3 = self.IPv6(src=self.source_ip, dst=self.host, nh=6)
            else:
                l3 = self.IP(src=self.source_ip, dst=self.host, proto=6)
            packet = l3 / self.Raw(load=self._fix_transport_checksum(bytes(data), l3))

            # Send via Scapy (handles routing, IP checksums, fragmentation)
            self.scapy_send(packet, verbose=False)

            self._log.debug(f"Sent {len(data)} bytes via Scapy to {self.host}")
            return len(data)

        except boofuzz_exception.BoofuzzTargetConnectionAborted:
            raise
        except Exception as e:
            raise aborted(e, "Failed to send via Scapy") from e

    def _fix_transport_checksum(self, segment: bytes, l3) -> bytes:
        """Fill in a zero TCP checksum, leaving every other byte untouched.

        The fuzzer's default TCP header carries chksum=0. A zero TCP checksum
        is INVALID for IPv4/IPv6 TCP (unlike UDP-over-IPv4), so mainstream
        stacks silently drop the segment and the default `oida fuzz tcp`
        campaign would reach the target with zero coverage.

        Only a *zero* checksum is replaced. A mutation that deliberately sets
        a NON-zero bogus checksum is a legitimate fuzz case and ships as-is.
        Segments too short to hold a checksum field are left alone.
        """
        if len(segment) < 18 or segment[16:18] != b"\x00\x00":
            return segment
        if self.ipv6:
            pseudo = (
                socket.inet_pton(socket.AF_INET6, l3.src)
                + socket.inet_pton(socket.AF_INET6, l3.dst)
                + struct.pack(">IBBBB", len(segment), 0, 0, 0, 6)
            )
        else:
            pseudo = (
                socket.inet_aton(l3.src)
                + socket.inet_aton(l3.dst)
                + struct.pack(">BBH", 0, 6, len(segment))
            )
        buf = pseudo + segment
        if len(buf) % 2:
            buf += b"\x00"
        total = sum(struct.unpack(f">{len(buf) // 2}H", buf))
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        chksum = ~total & 0xFFFF
        return segment[:16] + struct.pack(">H", chksum) + segment[18:]

    def recv(self, size: int = 65535) -> bytes:
        """
        Receive data (not implemented for raw mode)

        Raw sockets in fuzzing mode typically don't need to receive responses.
        If response analysis is needed, use a separate sniffer.

        Returns:
            Empty bytes. The result is also stored in ``last_recv`` so a stale
            response from an earlier case is never re-parsed by state tracking.
        """
        self.last_recv = b""
        return self.last_recv

    # Compatibility methods for boofuzz interface
    def __enter__(self):
        self.open()
        return self

    def __exit__(self, _exc_type, _exc_val, _exc_tb):
        self.close()

    @property
    def alive(self) -> bool:
        """Check if connection is alive"""
        return self._sock is not None

    @property
    def info(self) -> str:
        """Connection info string for boofuzz logging"""
        proto = "ipv6" if self.ipv6 else "ipv4"
        return f"scapy-{proto}://{self.source_ip}->{self.host}:{self.port}"
