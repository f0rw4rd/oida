"""MikroTik Neighbor Discovery Protocol (MNDPScanner, UDP 5678, broadcast).

References:
- MNDP packet/TLV layout (Wireshark dissector + MikroTik docs):
  https://gitlab.com/wireshark/wireshark/-/raw/master/epan/dissectors/packet-mndp.c
  https://help.mikrotik.com/docs/spaces/ROS/pages/24805517/Neighbor+discovery
"""

import struct
import threading
import time
from datetime import datetime
from typing import Any, Dict, Optional

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import (
    create_udp_socket,
    get_all_broadcast_addresses,
    validate_interface,
    validate_subnet,
    validate_timeout,
)
from oida.utils.rate_limiter import sendto
from oida.utils.ics_logger import get_module_logger


logger = get_module_logger(__name__)


class MNDPScanner:
    """MikroTik Neighbor Discovery Protocol (UDP 5678, broadcast).

    MikroTik devices periodically broadcast MNDP announcements; sending an
    empty datagram to the broadcast address solicits immediate replies. Each
    announcement is TLV-encoded with identity, version, board and addresses.

    Protocol (per Wireshark packet-mndp.c):
    - Header: 2 bytes + 16-bit BE sequence number.
    - TLV: type(2 BE) + length(2 BE) + value. Key types:
        1 MAC(6), 5 Identity(str), 7 Version(str), 8 Platform(str),
        10 Uptime, 11 Software-ID(str), 12 Board(str), 15 IPv6(16),
        16 Interface(str), 17 IPv4(4).

    OT-safety: safe - listening is passive; the solicitation is a single empty
    broadcast datagram.
    """

    PORT = 5678
    SOLICIT = b"\x00\x00\x00\x00"  # empty MNDP header to trigger replies

    # TLV type -> (key, kind). kind: "str", "mac", "ipv4", "ipv6", "u32".
    _TLV = {
        1: ("mac", "mac"),
        5: ("identity", "str"),
        7: ("version", "str"),
        8: ("platform", "str"),
        10: ("uptime", "u32"),
        11: ("software_id", "str"),
        12: ("board", "str"),
        15: ("ipv6", "ipv6"),
        16: ("interface", "str"),
        17: ("ipv4", "ipv4"),
    }

    def __init__(self, interface: str, subnet: Optional[str] = None, timeout: int = 10):
        self.interface = validate_interface(interface)
        self.subnet = validate_subnet(subnet)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()

    def scan(self) -> Dict[str, DiscoveredDevice]:
        sock = None
        try:
            sock = create_udp_socket(self.interface, timeout=0.5, broadcast=True)
            for addr in get_all_broadcast_addresses(self.interface, self.subnet):
                sendto(sock, self.SOLICIT, (addr, self.PORT))
                logger.debug(f"MNDP: solicited {addr}:{self.PORT}")

            start_time = time.time()
            while time.time() - start_time < self.timeout:
                try:
                    data, addr = sock.recvfrom(4096)
                    device = self._parse_response(data, addr[0])
                    if device:
                        with self._lock:
                            key = device.ip_addresses[0] if device.ip_addresses else addr[0]
                            self.discovered_devices[key] = device
                            logger.debug(f"MNDP: found {key}")
                except TimeoutError:
                    continue
                except OSError as e:
                    logger.debug(f"MNDP socket error: {e}")

            logger.info(f"MNDP found {len(self.discovered_devices)} devices")
        except OSError as e:
            logger.warning(f"MNDP discovery socket error: {e}")
        except Exception as e:
            logger.warning(f"MNDP discovery failed: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except OSError as e:
                    logger.debug(f"sock.close(): {e}")
        return self.discovered_devices

    def _parse_response(self, data: bytes, ip: str) -> Optional[DiscoveredDevice]:
        """Parse an MNDP announcement (TLV-encoded after a 4-byte header)."""
        # 2-byte header + 2-byte sequence, then TLVs.
        if len(data) < 4:
            return None
        body = data[4:]

        fields: Dict[str, Any] = {}
        mac = ""
        reported_ip = ""
        pos = 0
        while pos + 4 <= len(body):
            ttype, tlen = struct.unpack_from(">HH", body, pos)
            value = body[pos + 4 : pos + 4 + tlen]
            if len(value) < tlen:
                break  # truncated TLV
            pos += 4 + tlen

            entry = self._TLV.get(ttype)
            if not entry:
                continue
            key, kind = entry
            if kind == "str":
                fields[key] = value.decode("utf-8", "replace").strip()
            elif kind == "mac" and len(value) >= 6:
                mac = ":".join(f"{x:02x}" for x in value[:6])
                fields["mac"] = mac
            elif kind == "ipv4" and len(value) >= 4:
                reported_ip = ".".join(str(x) for x in value[:4])
                fields["ipv4"] = reported_ip
            elif kind == "ipv6" and len(value) >= 16:
                fields["ipv6"] = value[:16].hex()
            elif kind == "u32" and len(value) >= 4:
                fields[key] = struct.unpack(">I", value[:4])[0]

        # An MNDP packet should carry at least an identity or MAC.
        if not fields or ("identity" not in fields and "mac" not in fields):
            return None

        ip_addresses = [reported_ip] if reported_ip else ([ip] if ip else [])
        identity = fields.get("identity", "")
        board = fields.get("board", "")
        return DiscoveredDevice(
            mac_address=mac,
            ip_addresses=ip_addresses,
            name=identity or f"MikroTik Device ({ip})",
            manufacturer="MikroTik",
            model=board,
            device_type="Network Equipment",
            description=f"MikroTik {board} {fields.get('version', '')}".strip(),
            discovered_by=["mndp"],
            discovery_reasons=["mndp:announce"],
            first_seen=datetime.now().isoformat(),
            last_seen=datetime.now().isoformat(),
            mndp_data=fields,
        )
