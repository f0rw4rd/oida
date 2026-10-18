"""
Raw Socket Connection for Low-Level Protocol Fuzzing

Provides raw socket functionality for IP, IPv6, and ICMP fuzzing.
"""

import socket
from typing import Optional

import logging

from boofuzz import exception as boofuzz_exception

logger = logging.getLogger(__name__)

# The Python build may not expose these AF_PACKET constants.
_SOL_PACKET = getattr(socket, "SOL_PACKET", 263)
_PACKET_IGNORE_OUTGOING = 23
_PACKET_OUTGOING = getattr(socket, "PACKET_OUTGOING", 4)


class RawSocketConnection:
    """
    Raw socket connection for low-level network fuzzing

    Supports:
    - Raw IP sockets (IPPROTO_RAW) - requires IP header in payload
    - ICMP/IGMP sockets - kernel builds the IP header only; the ICMP/IGMP
      checksum is NOT computed by the kernel (see ``fix_checksum``)
    - Raw Ethernet sockets (AF_PACKET, protocol="l2"; Linux only)
    - Custom protocol injection
    - MAC address specification
    """

    def __init__(
        self,
        host: str,
        port: int = 0,
        interface: Optional[str] = None,
        protocol: str = "raw",
        timeout: float = 2.0,
        fix_checksum: bool = False,
        hop_limit: Optional[int] = None,
    ):
        """
        Initialize raw socket connection

        Args:
            host: Target IP address
            port: Target port (optional, used for higher-level protocols)
            interface: Network interface to bind to (e.g., 'eth0')
            protocol: Socket protocol type ('raw', 'icmp', 'igmp', 'icmpv6', 'l2').
                'l2' sends complete Ethernet frames over AF_PACKET and needs
                ``interface``.
            timeout: Socket recv/send timeout in seconds. Required so that
                recv() can actually time out instead of blocking forever --
                for protocol="raw" (IPPROTO_RAW) the socket is send-only and
                the kernel never delivers inbound packets, so boofuzz's
                default receive-after-send would otherwise hang the first
                test case indefinitely.
            fix_checksum: For protocol 'icmp'/'igmp', recompute the Internet
                checksum (bytes 2-3) before sending. The kernel does not do
                this for raw ICMPv4/IGMP sockets, so a message rendered with a
                zero placeholder is otherwise dropped by the target. Off by
                default because checksum fuzzing needs the bytes untouched.
            hop_limit: For protocol 'icmpv6', the IPv6 hop limit applied to
                unicast and multicast sends (IPV6_UNICAST_HOPS /
                IPV6_MULTICAST_HOPS). NDP requires 255 (RFC 4861 s7.1); the
                kernel default is 64 unicast / 1 multicast. None keeps the
                kernel default.
        """
        self.host = host
        self.port = port
        self.interface = interface
        self.protocol = protocol.lower()
        self.timeout = timeout
        self.fix_checksum = fix_checksum
        if hop_limit is not None and not 0 <= int(hop_limit) <= 255:
            raise ValueError(f"hop_limit must be 0-255, got {hop_limit}")
        self.hop_limit = None if hop_limit is None else int(hop_limit)
        self._sock = None
        self._sock_type = None
        self.max_raw_size = 65535
        # Effectiveness counters (same flat shape the session manager reads
        # from the TCP/UDP connections). send_errors exists because a raw send
        # failure is mapped to a per-case abort that boofuzz records and skips:
        # a transport that rejects every frame would otherwise look like a
        # clean campaign against a target that never crashed.
        self.effectiveness = {
            "sent": 0,
            "send_errors": 0,
            "replies": 0,
            "bytes_sent": 0,
            "bytes_recv": 0,
        }
        self.last_send_error: Optional[str] = None

    def open(self):
        """Open the raw socket connection"""
        try:
            if self.protocol == "l2":
                # Layer-2 socket: the payload is a complete Ethernet frame
                # (dst MAC + src MAC + EtherType + PDU), so there is no IP
                # layer at all. AF_PACKET exists on Linux only.
                if not hasattr(socket, "AF_PACKET"):
                    raise OSError(
                        "L2 (raw Ethernet) fuzzing requires Linux AF_PACKET sockets; "
                        "this platform does not provide them"
                    )
                if not self.interface:
                    raise ValueError("L2 raw socket requires a network interface (e.g. 'eth0')")
                self._sock = socket.socket(
                    socket.AF_PACKET,
                    socket.SOCK_RAW,
                    socket.htons(0x0003),  # ETH_P_ALL
                )
                self._sock.bind((self.interface, 0))
                # ETH_P_ALL also delivers our own outgoing frames; ask the
                # kernel (>= 5.20) not to, else recv() mistakes the fuzzer's
                # own send for a target reply. recv() filters as a fallback.
                try:
                    self._sock.setsockopt(
                        _SOL_PACKET,
                        getattr(socket, "PACKET_IGNORE_OUTGOING", _PACKET_IGNORE_OUTGOING),
                        1,
                    )
                except OSError as e:
                    logger.debug(f"PACKET_IGNORE_OUTGOING unavailable: {e}")
                self._sock_type = "l2"
            elif self.protocol == "icmp":
                # ICMP socket - kernel builds the IP header only; it does NOT
                # compute the ICMP checksum (see fix_checksum).
                # We only provide ICMP header + payload
                self._sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
                self._sock_type = "icmp"
            elif self.protocol == "igmp":
                # IGMP socket - kernel builds the IP header (NO IP_HDRINCL), we
                # supply only the IGMP message. Without this, an IGMP fuzzer on a
                # plain IPPROTO_RAW/IP_HDRINCL socket would have its first bytes
                # (Type/MaxResp) parsed as an IP header -> EINVAL / never sent.
                self._sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IGMP)
                self._sock_type = "igmp"
            elif self.protocol == "icmpv6":
                # ICMPv6 socket
                # The kernel builds the IPv6 header and (RFC 3542 s3.1) always
                # overwrites the ICMPv6 checksum, so a deliberately bad
                # checksum cannot be sent on this socket.
                self._sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
                if self.hop_limit is not None:
                    self._sock.setsockopt(
                        socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, self.hop_limit
                    )
                    self._sock.setsockopt(
                        socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, self.hop_limit
                    )
                self._sock_type = "icmpv6"
            else:
                # Use IPPROTO_RAW socket - we provide complete IP+TCP packets
                # Why IPPROTO_RAW and not IPPROTO_TCP:
                # - IPPROTO_TCP: OS adds IP, but also interferes with TCP stack (sends RST)
                # - IPPROTO_RAW: OS doesn't touch our packets at all - complete control
                # This requires IP headers (see ip_header_minimal.py) but enables true raw fuzzing
                self._sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
                self._sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                self._sock_type = "raw"  # We provide IP+TCP headers

            # Apply the recv/send timeout to every socket variant so that
            # recv() -> recvfrom() can raise socket.timeout (handled below)
            # instead of blocking forever on send-only IPPROTO_RAW sockets.
            self._sock.settimeout(self.timeout)

        except PermissionError:
            raise Exception("Raw sockets require root/administrator privileges")
        except (OSError, ValueError) as e:
            if self._sock is not None:
                self._sock.close()
                self._sock = None
            raise Exception(f"Failed to create raw socket: {e}")
        except Exception as e:
            raise Exception(f"Failed to create raw socket: {e}")

    def close(self):
        """Close the raw socket connection"""
        if self._sock:
            self._sock.close()
            self._sock = None

    @staticmethod
    def _with_internet_checksum(data: bytes) -> bytes:
        """Return data with the RFC 1071 checksum written into bytes 2-3."""
        buf = data[:2] + b"\x00\x00" + data[4:]
        total = 0
        padded = buf + b"\x00" if len(buf) % 2 else buf
        for i in range(0, len(padded), 2):
            total += (padded[i] << 8) | padded[i + 1]
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        csum = (~total) & 0xFFFF
        return buf[:2] + csum.to_bytes(2, "big") + buf[4:]

    def send(self, data: bytes) -> int:
        """
        Send raw packet data

        Args:
            data: Raw packet bytes (including all headers)

        Returns:
            Number of bytes sent
        """
        if not self._sock:
            raise boofuzz_exception.BoofuzzTargetConnectionAborted(
                socket_errno=None, socket_errmsg="Socket not open"
            )

        if self.fix_checksum and self._sock_type in ("icmp", "igmp") and len(data) >= 4:
            data = self._with_internet_checksum(data)

        try:
            if self._sock_type == "l2":
                # Frame is already complete and the socket is bound to the
                # interface: no destination address, no IP layer.
                n = self._sock.send(data)
            else:
                # Raw IP socket: send to destination.
                n = self._sock.sendto(data, (self.host, 0))
        except OSError as e:
            self.effectiveness["send_errors"] += 1
            self.last_send_error = str(e)
            # boofuzz's session only catches its own BoofuzzTargetConnection*
            # types; a builtin OSError/ConnectionError propagates and aborts
            # the whole campaign instead of recording the failed case. A
            # fuzzed L2 frame that the kernel rejects (bad length, MTU, ...)
            # must be recorded and skipped, not fatal (same mapping as udp.py).
            raise boofuzz_exception.BoofuzzTargetConnectionAborted(
                socket_errno=e.errno, socket_errmsg=f"Failed to send data: {e}"
            ) from e
        self.effectiveness["sent"] += 1
        self.effectiveness["bytes_sent"] += n
        return n

    def recv(self, max_bytes: int = 65535) -> bytes:
        """
        Receive raw packet data

        Args:
            max_bytes: Maximum bytes to receive

        Returns:
            Received packet bytes
        """
        if not self._sock:
            raise boofuzz_exception.BoofuzzTargetConnectionAborted(
                socket_errno=None, socket_errmsg="Socket not open"
            )

        try:
            while True:
                data, addr = self._sock.recvfrom(max_bytes)
                # Skip our own transmitted frames (AF_PACKET sockaddr_ll:
                # addr[2] is the packet type).
                if (
                    self._sock_type == "l2"
                    and isinstance(addr, tuple)
                    and len(addr) > 2
                    and addr[2] == _PACKET_OUTGOING
                ):
                    continue
                break
            if data:
                self.effectiveness["replies"] += 1
                self.effectiveness["bytes_recv"] += len(data)
            return data
        except socket.timeout as e:
            logger.debug(f"recvfrom timed out: {e}")
            return b""
        except OSError as e:
            raise boofuzz_exception.BoofuzzTargetConnectionAborted(
                socket_errno=e.errno, socket_errmsg=f"Failed to receive data: {e}"
            ) from e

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
        sock_type_str = self._sock_type if self._sock_type else "unknown"
        return f"raw-{sock_type_str}://{self.host}:{self.port}"
