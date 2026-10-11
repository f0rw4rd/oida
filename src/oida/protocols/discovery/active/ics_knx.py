"""KNX/EIB building automation discovery (KNXScanner, KNXnet/IP search)."""

import socket
import struct
import threading
import time
from datetime import datetime
from typing import Dict

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import (
    create_udp_socket,
    get_interface_ip,
    validate_interface,
    validate_timeout,
)
from oida.utils.rate_limiter import sendto
from oida.utils.ics_logger import get_module_logger


logger = get_module_logger(__name__)


class KNXScanner:
    """KNX/EIB device discovery via multicast search

    KNX uses multicast on 224.0.23.12:3671 for discovery.
    Sends SearchRequest and listens for SearchResponse.
    """

    KNX_MULTICAST_ADDR = "224.0.23.12"
    KNX_PORT = 3671

    def __init__(self, interface: str, timeout: int = 10):
        self.interface = validate_interface(interface)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Send KNXnet/IP SearchRequest and collect responses"""
        # Get interface IP for HPAI field in KNX packet
        local_ip = get_interface_ip(self.interface)
        if not local_ip:
            logger.debug(f"KNX: Could not get IP for {self.interface}, skipping")
            return self.discovered_devices

        try:
            sock = create_udp_socket(self.interface, timeout=2.0, multicast_ttl=1)
            try:
                local_port = sock.getsockname()[1]

                # Build KNXnet/IP SearchRequest
                # Header: size (1), version (1), service type (2), total length (2)
                header = struct.pack(">BBHH", 0x06, 0x10, 0x0201, 14)  # SEARCH_REQUEST

                # HPAI (Host Protocol Address Information)
                # Structure: length (1), protocol (1 = UDP), IP (4), port (2)
                ip_bytes = socket.inet_aton(local_ip)
                hpai = struct.pack(">BB", 8, 0x01) + ip_bytes + struct.pack(">H", local_port)

                search_request = header + hpai

                # Send to multicast (rate-limited)
                sendto(sock, search_request, (self.KNX_MULTICAST_ADDR, self.KNX_PORT))

                # Collect responses (single send only - no resend to avoid OT disruption)
                start_time = time.time()
                while time.time() - start_time < self.timeout:
                    try:
                        data, addr = sock.recvfrom(1024)
                        self._parse_search_response(data, addr[0])
                    except TimeoutError:
                        pass  # No resend - OT safety
                    except Exception as e:
                        logger.debug(f"KNX recv error: {e}")

                logger.info(f"KNX found {len(self.discovered_devices)} devices")
            finally:
                sock.close()

        except Exception as e:
            logger.error(f"KNX discovery error: {e}")

        return self.discovered_devices

    def _parse_search_response(self, data: bytes, ip: str) -> None:
        """Parse KNXnet/IP SearchResponse"""
        try:
            if len(data) < 14:
                return

            # Parse header
            header_len, version, service_type, total_len = struct.unpack(">BBHH", data[:6])

            if service_type != 0x0202:  # SEARCH_RESPONSE
                return

            # Skip to DIB (Device Information Block)
            offset = 6

            # Skip control endpoint HPAI (8 bytes)
            if offset + 8 > len(data):
                return
            offset += 8

            # Parse DIB Device Info
            if offset + 2 > len(data):
                return

            dib_len = data[offset]
            dib_type = data[offset + 1]

            if dib_type == 0x01 and dib_len >= 54:  # DEVICE_INFO
                # Parse device info
                # Medium (1), Status (1), Individual Address (2), Project ID (2)
                # Serial (6), Multicast (4), MAC (6), Name (30)
                #
                # dib_len is the value CLAIMED by the response; it is not proof
                # that the datagram actually carries that many bytes (a
                # truncated/short SearchResponse still passes the >= 54 check
                # above). Every deeper field read below is bounds-checked
                # against the real buffer so a truncated DIB still yields a
                # device record with whatever fields fit, instead of raising
                # IndexError/struct.error into the catch-all and silently
                # dropping the device.

                medium = data[offset + 2] if offset + 2 < len(data) else 0
                status = data[offset + 3] if offset + 3 < len(data) else 0

                if offset + 6 <= len(data):
                    individual_addr = struct.unpack(">H", data[offset + 4 : offset + 6])[0]
                    # Extract individual address parts
                    area = (individual_addr >> 12) & 0x0F
                    line = (individual_addr >> 8) & 0x0F
                    device_num = individual_addr & 0xFF
                    knx_addr = f"{area}.{line}.{device_num}"
                else:
                    knx_addr = ""

                # MAC address (offset + 24)
                mac_offset = offset + 24
                if mac_offset + 6 <= len(data):
                    mac = ":".join(f"{b:02x}" for b in data[mac_offset : mac_offset + 6])
                else:
                    mac = ""

                # Device name (offset + 30, 30 bytes max)
                name_offset = offset + 30
                name = ""
                if name_offset < len(data):
                    name_end = min(name_offset + 30, len(data))
                    name = (
                        data[name_offset:name_end].decode("ascii", errors="ignore").rstrip("\x00")
                    )

                knx_data = {
                    "individual_address": knx_addr,
                    "medium": self._get_medium_type(medium),
                    "status": status,
                    "programming_mode": bool(status & 0x01),
                }

                with self._lock:
                    key = mac if mac else ip
                    if key not in self.discovered_devices:
                        device = DiscoveredDevice(
                            mac_address=mac,
                            ip_addresses=[ip],
                            name=name,
                            device_type="KNX Device",
                            discovered_by=["knx"],
                            first_seen=datetime.now().isoformat(),
                            last_seen=datetime.now().isoformat(),
                            knx_data=knx_data,
                        )
                        self.discovered_devices[key] = device
                    else:
                        self.discovered_devices[key].knx_data = knx_data
                        self.discovered_devices[key].last_seen = datetime.now().isoformat()

        except Exception as e:
            logger.debug(f"Error parsing KNX response from {ip}: {e}")

    def _get_medium_type(self, medium: int) -> str:
        """Get KNX medium type string"""
        media = {
            0x01: "TP (Twisted Pair)",
            0x02: "PL (Powerline)",
            0x04: "RF (Radio Frequency)",
            0x20: "IP",
        }
        return media.get(medium, f"Unknown ({medium})")
