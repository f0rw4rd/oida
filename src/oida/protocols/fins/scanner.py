"""
Omron FINS Layer-1 scanner.

Read-only stdlib client (no third-party dependency) for the FINS command
subset a security assessment needs, per the Omron FINS command reference
(W227) and CS/CJ Ethernet Units manual (W342):

  * ``0101`` MEMORY AREA READ    - words or bits from DM/CIO/W/H/A/EM
  * ``0501`` CONTROLLER DATA READ - CPU model / version
  * ``0601`` CONTROLLER STATUS READ - run/stop status, mode, error flags

No write path exists in this scanner.

Transports: FINS/UDP (default port 9600) frames the raw 10-byte FINS
header directly in one datagram; FINS/TCP wraps every FINS frame in a
16-byte FINS/TCP header after a node-address handshake (client command 0
-> server command 1). Requests carry an incrementing SID; a response
whose SID does not match is rejected (no retries - per-call sessions,
bounded parsing).
"""

import socket
import struct
from typing import Any, Dict, List, Optional

from oida.utils.base_scanner import BaseScanner
from oida.utils.socket_helpers import get_local_ip

FINS_HEADER_LEN = 10
DEFAULT_FINS_PORT = 9600
# Bounded receive - the largest read here (500 words) is ~1KB + headers.
MAX_RESPONSE_BYTES = 4096
DEFAULT_GCT = 0x02

# ICF bits: 0x80 = gateway use, 0x40 = response frame.
ICF_COMMAND = 0x80
ICF_RESPONSE_BIT = 0x40

# Command codes (MRC, SRC).
CMD_MEMORY_AREA_READ = (0x01, 0x01)
CMD_CONTROLLER_DATA_READ = (0x05, 0x01)
CMD_CONTROLLER_STATUS_READ = (0x06, 0x01)

# FINS/TCP framing (W342 sec. 7): 'FINS' magic + length + command + error.
FINS_TCP_MAGIC = b"FINS"
FINS_TCP_HEADER = struct.Struct(">4sIII")
FINS_TCP_CMD_CLIENT_NODE = 0
FINS_TCP_CMD_SERVER_NODE = 1
FINS_TCP_CMD_FINS_FRAME = 2
FINS_TCP_ERRORS = {
    0x00000001: "the FINS/TCP header is not 'FINS'",
    0x00000002: "the data length is too long",
    0x00000003: "the command is not supported",
    0x00000020: "all connections are in use",
    0x00000021: "the specified node is already connected",
    0x00000022: "attempt to access a protected node from an unspecified IP",
    0x00000023: "the client FINS node address is out of range",
    0x00000024: "the same FINS node address is being used by client and server",
    0x00000025: "all available node addresses are in use",
}

# Read caps: match the largest single FINS read most units accept and keep
# every response inside MAX_RESPONSE_BYTES.
MAX_WORDS = 500
MAX_BITS = 256

# 0601 CONTROLLER STATUS READ decode maps (W227).
RUN_STATUS = {0x00: "stop", 0x01: "run", 0x80: "cpu_standby"}
RUN_MODES = {0x00: "PROGRAM", 0x02: "MONITOR", 0x04: "RUN"}

# FINS end codes (main<<8 | sub), flag bits stripped - common subset per
# W227 sec. 5 / W342 sec. 8; unlisted codes print numerically.
END_CODES: Dict[int, str] = {
    0x0000: "normal completion",
    0x0101: "local node not in network",
    0x0103: "retries failed",
    0x0106: "node address duplication",
    0x0201: "destination node not in network",
    0x0202: "unit missing",
    0x0204: "destination node busy",
    0x0205: "response timeout",
    0x0301: "communications controller error",
    0x0302: "CPU unit error",
    0x0304: "unit number error",
    0x0401: "undefined command",
    0x0402: "not supported by model/version",
    0x0501: "destination address setting error",
    0x0502: "no routing tables",
    0x0503: "routing table error",
    0x0504: "too many relays",
    0x1001: "command too long",
    0x1002: "command too short",
    0x1003: "elements/data don't match",
    0x1004: "command format error",
    0x1005: "header error",
    0x1101: "area classification missing / wrong memory area code",
    0x1102: "access size error",
    0x1103: "address range error",
    0x1104: "address range exceeded",
    0x110B: "response too long",
    0x110C: "parameter error",
    0x2002: "protected",
    0x2101: "read-only area",
    0x2102: "protected (write)",
    0x2202: "not possible while running",
    0x2203: "wrong PLC mode (PROGRAM)",
    0x2205: "wrong PLC mode (MONITOR)",
    0x2206: "wrong PLC mode (RUN)",
    0x2301: "file device missing",
    0x2302: "memory missing",
    0x3001: "no access right",
    0x4001: "service aborted",
}


class FinsError(Exception):
    """FINS client failure (framing, end codes, transport)."""


class FinsFramingError(FinsError):
    """The peer's bytes do not parse as the expected FINS frame."""


class FinsEndCodeError(FinsError):
    """The PLC answered with a non-zero FINS end code."""

    def __init__(self, end_code: int) -> None:
        self.end_code = end_code
        meaning = END_CODES.get(end_code, "unlisted end code (Omron W227 sec. 5)")
        super().__init__(f"FINS end code 0x{end_code:04X}: {meaning}")


class FinsTimeoutError(FinsError):
    """No FINS answer within the timeout (silent UDP is the normal case)."""


def _last_ip_octet(host: str) -> int:
    """Default FINS node number from an IPv4 host's last octet (0 if not IPv4).

    The common 'automatic address conversion' convention on Omron Ethernet
    units: IP last octet == FINS node.
    """
    tail = host.rsplit(".", 1)[-1]
    try:
        value = int(tail)
    except ValueError:
        return 0
    return value if 0 <= value <= 254 else 0


def _local_fins_node(host: str) -> int:
    """Our FINS/UDP source node: last octet of the local IP routed to host.

    Falls back to node 1 when no IPv4 route resolves or the octet is not a
    valid node (0 or 255).
    """
    local_ip, _err = get_local_ip(host, fallback="")
    if not local_ip:
        return 1
    return _last_ip_octet(local_ip) or 1


def make_fins_frame(sid: int, command: bytes, da1: int = 0, sa1: int = 1) -> bytes:
    """Build a raw FINS command frame (pure, unit-testable).

    Header layout: ICF/RSV/GCT/DNA/DA1/DA2/SNA/SA1/SA2/SID.
    """
    return (
        bytes(
            (
                ICF_COMMAND,
                0x00,
                DEFAULT_GCT,
                0x00,
                da1 & 0xFF,
                0x00,
                0x00,
                sa1 & 0xFF,
                0x00,
                sid & 0xFF,
            )
        )
        + command
    )


def parse_fins_response(data: bytes, expect_sid: int, expect_mrc: int, expect_src: int) -> bytes:
    """Validate a FINS response frame; return the payload after the end code.

    Bounded, fail-fast: minimum length, response ICF bit, SID match
    (mismatch = stale/foreign datagram - rejected, not retried),
    MRC/SRC echo, then the 2-byte end code with flag bits stripped.
    """
    if len(data) < FINS_HEADER_LEN + 4:
        raise FinsFramingError(
            f"FINS response too short ({len(data)} bytes < {FINS_HEADER_LEN + 4}) - "
            f"the peer is not speaking FINS"
        )
    if len(data) > MAX_RESPONSE_BYTES:
        raise FinsFramingError(f"FINS response too long ({len(data)} bytes > {MAX_RESPONSE_BYTES})")
    icf = data[0]
    if not icf & ICF_RESPONSE_BIT:
        raise FinsFramingError(f"FINS frame is not a response (ICF=0x{icf:02X})")
    sid = data[9]
    if sid != (expect_sid & 0xFF):
        raise FinsFramingError(
            f"FINS SID mismatch: sent {expect_sid & 0xFF}, response carries {sid} "
            f"(stale or foreign frame - rejected, not retried)"
        )
    mrc, src = data[10], data[11]
    if (mrc, src) != (expect_mrc, expect_src):
        raise FinsFramingError(
            f"FINS command echo mismatch: sent {expect_mrc:02X}{expect_src:02X}, "
            f"response says {mrc:02X}{src:02X}"
        )
    main, sub = data[12], data[13]
    end_code = ((main & 0x7F) << 8) | (sub & 0x3F)
    if end_code != 0x0000:
        raise FinsEndCodeError(end_code)
    return data[FINS_HEADER_LEN + 4 :]


class FINSScanner(BaseScanner):
    """Read-only Omron FINS client (UDP default, TCP optional)."""

    def get_protocol_name(self) -> str:
        return "fins"

    def get_default_port(self) -> int:
        return 9600

    def check_dependencies(self) -> bool:
        return True  # stdlib only

    def __init__(self, args: Optional[Dict[str, Any]] = None):
        super().__init__(args or {"rhost": "127.0.0.1"})
        self.protocol_name = "FINS"
        self.host = ""
        self.port = DEFAULT_FINS_PORT
        self.timeout = 5.0
        self.transport = "udp"
        self._sock: Optional[socket.socket] = None
        self._sid = 0
        self._da1 = 0
        self._sa1 = 1

    def configure(self, host: str, port: int, timeout: float, transport: str = "udp") -> None:
        self.host = host
        self.port = int(port or DEFAULT_FINS_PORT)
        self.timeout = float(timeout)
        self.transport = transport
        if transport == "udp":
            # Automatic address conversion: node = IP last octet, on both
            # ends. SA1 is where the PLC sends the reply, so it must be our
            # own node (the local address routed to the PLC), not a fixed
            # 1 - with a static node table the PLC would answer x.x.x.1.
            self._da1 = _last_ip_octet(host)
            self._sa1 = _local_fins_node(host)

    def _next_sid(self) -> int:
        self._sid = (self._sid % 0xFF) + 1  # 1..255, skipping 0
        return self._sid

    # -- transport -------------------------------------------------------

    def connect(self) -> Any:
        """Open the transport; the first FINS exchange proves the peer."""
        if self.transport == "tcp":
            return self._connect_tcp()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(self.timeout)
        if self._sock is not None:
            # Reconnect must not leak the previous socket.
            self.close()
        self._sock = sock
        # UDP "connect" is proven by the first command round-trip, not by
        # bind() - return the socket, create_conn_obj's probe decides.
        return sock

    def _connect_tcp(self) -> Any:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect((self.host, self.port))
            # Node-address handshake: command 0 (0 = auto-assign) ->
            # command 1 response carrying (client node, server node).
            self._sock = sock
            self._send_tcp(FINS_TCP_CMD_CLIENT_NODE, struct.pack(">I", 0))
            command, body = self._read_tcp()
            if command != FINS_TCP_CMD_SERVER_NODE or len(body) < 8:
                raise FinsFramingError(
                    f"FINS/TCP handshake failed: expected command 1 with 8-byte "
                    f"body, got command {command} with {len(body)} bytes"
                )
            client_node, server_node = struct.unpack(">II", body[:8])
            self._sa1 = client_node & 0xFF
            self._da1 = server_node & 0xFF
            return sock
        except Exception:
            # A failed connect/handshake must not leak the socket.
            self.close()
            raise

    def execute(self, command: bytes) -> bytes:
        """Send one FINS command, return the payload after the end code."""
        if self._sock is None:
            raise FinsError("FINS client is not connected (call connect())")
        sid = self._next_sid()
        frame = make_fins_frame(sid, command, da1=self._da1, sa1=self._sa1)
        if self.transport == "tcp":
            self._send_tcp(FINS_TCP_CMD_FINS_FRAME, frame)
            tcp_command, body = self._read_tcp()
            if tcp_command != FINS_TCP_CMD_FINS_FRAME:
                raise FinsFramingError(
                    f"FINS/TCP peer answered command {tcp_command}, expected "
                    f"{FINS_TCP_CMD_FINS_FRAME} (FINS frame)"
                )
            return parse_fins_response(
                body, expect_sid=sid, expect_mrc=command[0], expect_src=command[1]
            )
        self._sock.sendto(frame, (self.host, self.port))
        try:
            data, addr = self._sock.recvfrom(MAX_RESPONSE_BYTES)
        except socket.timeout:
            raise FinsTimeoutError(
                f"no FINS answer from {self.host}:{self.port}/udp within {self.timeout:g}s"
            ) from None
        # FINS/UDP is unauthenticated; the SID is guessable (1, 2, 3...), so a
        # datagram from ANY other source with the right SID would otherwise be
        # accepted as the PLC's answer. Only frames from the target itself
        # count; foreign ones are rejected, not consumed as data.
        if addr[0] != self.host:
            raise FinsFramingError(
                f"FINS answer came from {addr[0]}:{addr[1]}, not {self.host}:{self.port} "
                "- spoofed or redirected frame, rejected"
            )
        return parse_fins_response(
            data, expect_sid=sid, expect_mrc=command[0], expect_src=command[1]
        )

    def _send_tcp(self, command: int, payload: bytes) -> None:
        # Length counts everything after the length field: command+error+payload.
        if self._sock is None:
            raise RuntimeError("_sock is not set")
        header = FINS_TCP_HEADER.pack(FINS_TCP_MAGIC, 8 + len(payload), command, 0)
        self._sock.sendall(header + payload)

    def _read_tcp(self) -> Any:
        header = self._recv_exactly(FINS_TCP_HEADER.size)
        magic, length, command, error_code = FINS_TCP_HEADER.unpack(header)
        if magic != FINS_TCP_MAGIC:
            raise FinsFramingError(
                f"FINS/TCP magic mismatch: {magic!r} - the peer is not speaking FINS/TCP framing"
            )
        if error_code != 0:
            meaning = FINS_TCP_ERRORS.get(error_code, "unlisted FINS/TCP error")
            raise FinsError(f"FINS/TCP error 0x{error_code:08X}: {meaning}")
        body_len = int(length) - 8
        if body_len < 0 or body_len > MAX_RESPONSE_BYTES:
            raise FinsFramingError(f"FINS/TCP length field out of bounds ({length})")
        body = self._recv_exactly(body_len) if body_len else b""
        return int(command), body

    def _recv_exactly(self, n: int) -> bytes:
        if self._sock is None:
            raise RuntimeError("_sock is not set")
        chunks: List[bytes] = []
        got = 0
        while got < n:
            try:
                chunk = self._sock.recv(n - got)
            except socket.timeout:
                raise FinsTimeoutError(
                    f"FINS/TCP peer stalled mid-frame ({got}/{n} bytes) within {self.timeout:g}s"
                ) from None
            if not chunk:
                raise FinsFramingError(f"FINS/TCP connection closed after {got}/{n} bytes")
            chunks.append(chunk)
            got += len(chunk)
        return b"".join(chunks)

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError as e:
                self.logger.debug(f"FINS socket close failed: {e}")
            self._sock = None

    def disconnect(self, connection: Any) -> None:
        self.close()

    def discover(self, connection: Any) -> Dict[str, Any]:
        """CPU + status document from an established connection."""
        return {
            "cpu": self.controller_data(),
            "status": self.controller_status(),
        }

    # -- reads (all read-only) -------------------------------------------

    def controller_data(self) -> Dict[str, Any]:
        """0501 CONTROLLER DATA READ -> CPU model + version."""
        payload = self.execute(bytes(CMD_CONTROLLER_DATA_READ))
        if len(payload) < 40:
            raise FinsFramingError(
                f"FINS controller-data payload too short ({len(payload)} bytes, "
                "expected 40: model + version)"
            )
        model = payload[0:20].split(b"\x00")[0].decode("ascii", "replace").strip()
        version = payload[20:40].split(b"\x00")[0].decode("ascii", "replace").strip()
        return {"model": model, "version": version}

    def controller_status(self) -> Dict[str, Any]:
        """0601 CONTROLLER STATUS READ -> run status/mode + error words."""
        payload = self.execute(bytes(CMD_CONTROLLER_STATUS_READ))
        if len(payload) < 6:
            raise FinsFramingError(
                f"FINS controller-status payload too short ({len(payload)} bytes)"
            )
        status, mode = payload[0], payload[1]
        fatal, non_fatal = struct.unpack(">HH", payload[2:6])
        return {
            "status": RUN_STATUS.get(status, f"unknown(0x{status:02X})"),
            "mode": RUN_MODES.get(mode, f"unknown(0x{mode:02X})"),
            "fatal_error_data": fatal,
            "non_fatal_error_data": non_fatal,
        }

    def memory_area_read(self, area_code: int, address: int, bit: int, count: int) -> bytes:
        cmd = bytes(CMD_MEMORY_AREA_READ) + struct.pack(
            ">BHBH", area_code & 0xFF, address & 0xFFFF, bit & 0xFF, count & 0xFFFF
        )
        return self.execute(cmd)

    def read_words(self, area_code: int, address: int, count: int) -> List[int]:
        count = min(int(count), MAX_WORDS)
        payload = self.memory_area_read(area_code, address, 0, count)
        if len(payload) < 2 * count:
            raise FinsFramingError(
                f"FINS word-read payload too short: {len(payload)} bytes for {count} words"
            )
        return list(struct.unpack(f">{count}H", payload[: 2 * count]))

    def read_bits(self, area_code: int, address: int, bit: int, count: int) -> List[bool]:
        count = min(int(count), MAX_BITS)
        payload = self.memory_area_read(area_code, address, bit, count)
        if len(payload) < count:
            raise FinsFramingError(
                f"FINS bit-read payload too short: {len(payload)} bytes for {count} bits"
            )
        return [bool(b & 0x01) for b in payload[:count]]


# CS/CJ-mode word area designation codes per W227/W342 (word code, bit
# code, last valid word address). EM is the current bank (0x98).
MEMORY_AREAS: Dict[str, Dict[str, int]] = {
    "CIO": {"word": 0xB0, "bit": 0x30, "max": 6143},
    "W": {"word": 0xB1, "bit": 0x31, "max": 511},
    "H": {"word": 0xB2, "bit": 0x32, "max": 511},
    "A": {"word": 0xB3, "bit": 0x33, "max": 959},
    "DM": {"word": 0x82, "bit": 0x02, "max": 32767},
    "EM": {"word": 0x98, "bit": 0x00, "max": 32767},  # bit access unsupported
}


def resolve_area(area: str, bit_access: bool = False) -> Dict[str, int]:
    """Resolve an area name (case-insensitive: DM/CIO/W/H/A/EM)."""
    key = str(area or "").strip().upper()
    found = MEMORY_AREAS.get(key)
    if found is None:
        raise ValueError(
            f"Unknown FINS memory area '{area}'. Supported: "
            f"{', '.join(MEMORY_AREAS)} (CS/CJ-mode codes)"
        )
    if bit_access and not found["bit"]:
        raise ValueError(
            f"FINS area '{key}' has no bit-access code (EM bit access is "
            f"undocumented) - use a word read instead"
        )
    return found
