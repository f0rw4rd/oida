"""CODESYS V3 PLC discovery (CODESYSScanner)."""

import struct
import threading
import time
from datetime import datetime
from typing import Dict, Optional, Set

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


class CODESYSScanner:
    """CODESYS V3 device discovery via UDP broadcast.

    CODESYS V3 uses UDP ports 1740-1743 for device discovery.
    Sends Network Service Request and listens for responses.
    """

    UDP_PORTS = [1740, 1741, 1742, 1743]
    MAGIC = 0xC5
    SERVICE_NETWORK_REQ = 0x03
    SERVICE_NETWORK_RES = 0x04

    # Address suffix for discovery packets (per reference implementation)
    ADDRESS_SUFFIX = b"\x80\x00\x00\x00"

    def __init__(
        self,
        interface: str,
        subnet: Optional[str] = None,
        timeout: int = 10,
    ):
        self.interface = validate_interface(interface)
        self.subnet = validate_subnet(subnet)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Send CODESYS V3 discovery broadcast and collect responses"""
        try:
            # Build discovery packet
            packet = self._build_discovery_packet()

            sock = create_udp_socket(self.interface, timeout=0.5, broadcast=True)
            try:
                # Get all broadcast addresses to reach devices on different subnets
                broadcast_addrs = get_all_broadcast_addresses(self.interface, self.subnet)

                # Send to all CODESYS UDP ports on all broadcast addresses (with delay for OT safety)
                for broadcast_addr in broadcast_addrs:
                    for i, port in enumerate(self.UDP_PORTS):
                        try:
                            sendto(sock, packet, (broadcast_addr, port))
                            logger.debug(f"CODESYS: Sent discovery to {broadcast_addr}:{port}")
                            # 200ms delay between sends to avoid packet bursts on OT networks
                            time.sleep(0.2)
                        except Exception as e:
                            logger.debug(f"CODESYS: Failed to send to {broadcast_addr}:{port}: {e}")

                # Collect responses
                start_time = time.time()
                seen_ips: Set[str] = set()

                while time.time() - start_time < self.timeout:
                    try:
                        data, addr = sock.recvfrom(4096)
                        ip = addr[0]
                        port = addr[1]

                        if ip in seen_ips:
                            continue

                        # Parse response
                        device_info = self._parse_discovery_response(data, ip, port)
                        if device_info:
                            seen_ips.add(ip)
                            with self._lock:
                                self.discovered_devices[ip] = device_info
                                logger.debug(f"CODESYS: Found {ip}:{port} - {device_info.name}")

                    except TimeoutError:
                        continue
                    except Exception as e:
                        logger.debug(f"CODESYS receive error: {e}")

                logger.info(f"CODESYS found {len(self.discovered_devices)} devices")
            finally:
                sock.close()

        except Exception as e:
            logger.warning(f"CODESYS discovery failed: {e}")

        return self.discovered_devices

    def _build_discovery_packet(self) -> bytes:
        """Build CODESYS V3 UDP discovery packet."""
        # Get local IP last octet for relative addressing. CODESYS is a LAN
        # protocol so use the broadcast address (which the discovery socket is
        # already bound to) as the route target instead of an external IP.
        from oida.utils.socket_helpers import get_local_ip

        src_ip_octet = 1
        local_ip, err = get_local_ip("255.255.255.255", fallback="0.0.0.0")
        if err is None:
            try:
                src_ip_octet = int(local_ip.split(".")[-1])
            except (ValueError, IndexError) as e:
                logger.debug(f"CODESYS: Could not parse local IP {local_ip}: {e}")
        else:
            logger.debug(f"CODESYS: Could not determine local IP: {err}")

        # PDU header (6 bytes) - fixed values from reference implementation
        hop_info = 0x74  # hop_count=14, header_len=4
        packet_info = 0x50  # priority=1, signal=0, addr_type=1 (relative), blk_len=0
        header = struct.pack(
            ">BBBBBB",
            self.MAGIC,
            hop_info,
            packet_info,
            self.SERVICE_NETWORK_REQ,
            0x00,  # message ID
            0x30,  # lengths: recv_len=3, send_len=0
        )

        # Relative address (4 bytes) + suffix (4 bytes)
        address = struct.pack(
            "BBBB",
            0x00,  # src port index (0 = 1740)
            src_ip_octet & 0xFF,
            0x00,  # dst port index
            0xFF,  # broadcast indicator
        )
        address = address + self.ADDRESS_SUFFIX  # Total 8 bytes

        # Discovery command (sub_command + version + message_id)
        command = struct.pack(
            "<HHI",
            0xC202,  # sub_command
            0x0103,  # version (259)
            0x03354024,  # message_id
        )

        return header + address + command

    def _parse_discovery_response(
        self, data: bytes, ip: str, port: int
    ) -> Optional[DiscoveredDevice]:
        """Parse CODESYS V3 discovery response."""
        try:
            if len(data) < 10:
                return None

            # Check magic byte
            if data[0] != self.MAGIC:
                return None

            # Check service ID (should be RES_NETWORK = 0x04)
            if len(data) > 3 and data[3] != self.SERVICE_NETWORK_RES:
                return None

            # Parse header
            packet_info = data[2]
            addr_type = (packet_info >> 4) & 0x01

            # Skip header (6 bytes) + address (4 relative or 12 full)
            offset = 6 + (4 if addr_type == 1 else 12)

            if len(data) <= offset + 2:
                return None

            # Parse NSClientHandleData version
            data_version = struct.unpack_from("<H", data, offset)[0]
            offset += 2

            # Parse device info using structured format
            device_name = ""
            vendor = ""
            node_name = ""
            version = ""
            max_channels = 0
            target_type = 0
            serial_number = ""

            # Structured header: the block below consumes
            # 4 + 2 + 4 + 2 + 2 + 2 + 4 + 4 + 4 = 28 bytes before the strings.
            # Guarding on 24 let a 24-27 byte header through, which then raised
            # struct.error on the final target_version unpack and was swallowed
            # by the broad handler below, silently dropping the whole response.
            if len(data) < offset + 28:
                return None

            # Parse header fields
            struct.unpack_from("<I", data, offset)[0]
            offset += 4

            max_channels = struct.unpack_from("<H", data, offset)[0]
            offset += 2

            struct.unpack_from("<I", data, offset)[0]
            offset += 4

            # String lengths (in UTF-16 character counts)
            node_name_length = struct.unpack_from("<H", data, offset)[0]
            offset += 2

            device_name_length = struct.unpack_from("<H", data, offset)[0]
            offset += 2

            vendor_name_length = struct.unpack_from("<H", data, offset)[0]
            offset += 2

            target_type = struct.unpack_from("<I", data, offset)[0]
            offset += 4

            struct.unpack_from("<I", data, offset)[0]
            offset += 4

            # Version as single 32-bit int with bit shifts
            target_version = struct.unpack_from("<I", data, offset)[0]
            offset += 4

            major = (target_version >> 24) & 0xFF
            minor = (target_version >> 16) & 0xFF
            build = (target_version >> 8) & 0xFF
            revision = target_version & 0xFF
            version = f"{major}.{minor}.{build}.{revision}"

            # Handle version 1024 (0x0400) extra fields
            serial_len = 0
            if data_version == 1024:
                if len(data) >= offset + 12:
                    offset += 4  # unknown2
                    serial_len = struct.unpack_from("<H", data, offset)[0]
                    offset += 2
                    padding_len = struct.unpack_from("<I", data, offset)[0]
                    offset += 4
                    offset += padding_len  # skip padding
                    offset += 2  # unknown3+unknown4

            # Parse UTF-16-LE strings with explicit lengths
            if node_name_length > 0 and len(data) >= offset + node_name_length * 2:
                node_name = data[offset : offset + node_name_length * 2].decode(
                    "utf-16-le", errors="replace"
                )
                offset += node_name_length * 2 + 2  # +2 for separator

            if device_name_length > 0 and len(data) >= offset + device_name_length * 2:
                raw_name = data[offset : offset + device_name_length * 2].decode(
                    "utf-16-le", errors="replace"
                )
                # Strip common prefixes
                for prefix in ["CODESYS Control for ", "CODESYS Control ", "CODESYS "]:
                    if raw_name.startswith(prefix):
                        raw_name = raw_name[len(prefix) :]
                        break
                device_name = raw_name.strip()
                offset += device_name_length * 2 + 2

            if vendor_name_length > 0 and len(data) >= offset + vendor_name_length * 2:
                vendor = data[offset : offset + vendor_name_length * 2].decode(
                    "utf-16-le", errors="replace"
                )
                offset += vendor_name_length * 2 + 2

            # Serial number for version 1024
            if data_version == 1024 and serial_len > 0 and len(data) >= offset + serial_len:
                serial_number = data[offset : offset + serial_len].decode("utf-8", errors="replace")

            codesys_data = {
                "protocol_version": "V3",
                "device_name": device_name,
                "vendor": vendor,
                "node_name": node_name,
                "version": version,
                "max_channels": max_channels,
                "target_type": target_type,
                "data_version": data_version,
                "serial_number": serial_number,
                "port": port,
            }

            return DiscoveredDevice(
                ip_addresses=[ip],
                name=device_name or node_name or f"CODESYS Device ({ip})",
                manufacturer=vendor or "CODESYS",
                model=device_name,
                device_type="CODESYS PLC",
                description=f"CODESYS V3 {version}" if version else "CODESYS V3",
                discovered_by=["codesys"],
                first_seen=datetime.now().isoformat(),
                last_seen=datetime.now().isoformat(),
                codesys_data=codesys_data,
            )

        except Exception as e:
            logger.debug(f"CODESYS parse error for {ip}: {e}")
            return None
