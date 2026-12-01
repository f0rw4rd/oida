"""NetBIOS name service discovery (NetBIOSScanner)."""

import struct
import threading
import time
from datetime import datetime
from typing import Dict, Optional, Set

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import (
    create_udp_socket,
    get_all_broadcast_addresses,
    is_valid_mac,
    validate_interface,
    validate_subnet,
    validate_timeout,
)
from oida.utils.rate_limiter import sendto
from oida.utils.ics_logger import get_module_logger


logger = get_module_logger(__name__)


class NetBIOSScanner:
    """NetBIOS Name Service discovery via broadcast queries"""

    NETBIOS_PORT = 137

    # NetBIOS suffix types
    SUFFIX_TYPES = {
        0x00: "Workstation",
        0x03: "Messenger Service",
        0x06: "RAS Server",
        0x1B: "Domain Master Browser",
        0x1C: "Domain Controllers",
        0x1D: "Master Browser",
        0x1E: "Browser Service Elections",
        0x1F: "NetDDE Service",
        0x20: "File Server",
        0x21: "RAS Client",
        0x22: "Exchange Interchange",
        0x23: "Exchange Store",
        0x24: "Exchange Directory",
        0x30: "Modem Sharing Server",
        0x31: "Modem Sharing Client",
        0x43: "SMS Clients Remote Control",
        0x44: "SMS Admin Remote Control Tool",
        0x45: "SMS Clients Remote Chat",
        0x46: "SMS Clients Remote Transfer",
        0x87: "Exchange MTA",
        0xBE: "Network Monitor Agent",
        0xBF: "Network Monitor Application",
    }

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
        """Send NetBIOS name query broadcast and collect responses"""
        try:
            # Build NBT Node Status query for wildcard name (*)
            query = self._build_nbstat_query()

            sock = create_udp_socket(self.interface, timeout=0.5, broadcast=True)
            try:
                # Send broadcast to all broadcast addresses to reach devices on different subnets
                broadcast_addrs = get_all_broadcast_addresses(self.interface, self.subnet)
                for i, broadcast_addr in enumerate(broadcast_addrs):
                    logger.debug(
                        f"NetBIOS: Broadcasting NBSTAT query to {broadcast_addr}:{self.NETBIOS_PORT}"
                    )
                    sendto(sock, query, (broadcast_addr, self.NETBIOS_PORT))
                    # Small delay between broadcasts
                    if i < len(broadcast_addrs) - 1:
                        time.sleep(0.1)

                # Collect responses
                start_time = time.time()
                seen_ips: Set[str] = set()

                while time.time() - start_time < self.timeout:
                    try:
                        data, addr = sock.recvfrom(4096)
                        ip = addr[0]

                        if ip in seen_ips:
                            continue
                        seen_ips.add(ip)

                        # Parse response
                        device_info = self._parse_nbstat_response(data, ip)
                        if device_info:
                            with self._lock:
                                self.discovered_devices[ip] = device_info
                                logger.debug(f"NetBIOS: Found {ip} - {device_info.name}")

                    except TimeoutError:
                        continue
                    except Exception as e:
                        logger.debug(f"NetBIOS receive error: {e}")
            finally:
                sock.close()

        except Exception as e:
            logger.warning(f"NetBIOS discovery failed: {e}")

        return self.discovered_devices

    def _build_nbstat_query(self) -> bytes:
        """Build NetBIOS Node Status query for wildcard name using Scapy layers"""
        import random
        from scapy.layers.netbios import NBNSHeader, NBNSQueryRequest

        query = NBNSHeader(
            NAME_TRN_ID=random.randint(0, 0xFFFF),
            OPCODE=0,
            NM_FLAGS=0,
            QDCOUNT=1,
        ) / NBNSQueryRequest(
            QUESTION_NAME="*",
            QUESTION_TYPE=0x0021,  # NBSTAT
            QUESTION_CLASS=0x0001,  # IN
        )
        return bytes(query)

    @staticmethod
    def _skip_name(data: bytes, offset: int) -> int:
        """Return the offset after a DNS-style name at ``offset``, or -1 if truncated.

        Handles a length-prefixed label sequence ending in a null byte and a
        compression pointer (0xC0, two bytes).
        """
        while offset < len(data):
            length = data[offset]
            if length == 0:
                return offset + 1
            if length & 0xC0 == 0xC0:
                return offset + 2 if offset + 2 <= len(data) else -1
            offset += length + 1
        return -1

    def _parse_nbstat_response(self, data: bytes, ip: str) -> Optional[DiscoveredDevice]:
        """Parse NetBIOS Node Status response"""
        try:
            if len(data) < 12:
                return None

            qdcount, ancount = struct.unpack(">HH", data[4:8])
            if ancount < 1:
                return None

            offset = 12

            # RFC 1002 4.2.18: a node status response carries no question
            # section (QDCOUNT=0); skip questions only when present.
            for _ in range(qdcount):
                offset = self._skip_name(data, offset)
                if offset < 0:
                    return None
                offset += 4  # QTYPE + QCLASS

            # Answer RR: name, TYPE(2) CLASS(2) TTL(4) RDLENGTH(2)
            offset = self._skip_name(data, offset)
            if offset < 0:
                return None
            offset += 10

            if offset >= len(data):
                return None

            # Number of names
            num_names = data[offset]
            offset += 1

            names = []
            services = []
            workgroup = None
            computer_name = None

            for _ in range(num_names):
                if offset + 18 > len(data):
                    break

                # Name (15 bytes) + suffix (1 byte) + flags (2 bytes)
                name_bytes = data[offset : offset + 15]
                suffix = data[offset + 15]
                flags = struct.unpack(">H", data[offset + 16 : offset + 18])[0]
                offset += 18

                try:
                    name = name_bytes.decode("ascii").strip()
                except UnicodeDecodeError:
                    name = name_bytes.hex()

                is_group = (flags & 0x8000) != 0
                suffix_desc = self.SUFFIX_TYPES.get(suffix, f"Unknown (0x{suffix:02X})")

                names.append(
                    {
                        "name": name,
                        "suffix": suffix,
                        "suffix_desc": suffix_desc,
                        "is_group": is_group,
                    }
                )

                # Extract computer name (suffix 0x00, not group)
                if suffix == 0x00 and not is_group and not computer_name:
                    computer_name = name

                # Extract workgroup/domain (suffix 0x00, group)
                if suffix == 0x00 and is_group:
                    workgroup = name

                # Track services
                if suffix in [0x20, 0x03, 0x1B, 0x1C, 0x1D]:
                    services.append(suffix_desc)

            # Extract MAC address (6 bytes after names)
            mac_address = None
            if offset + 6 <= len(data):
                mac_bytes = data[offset : offset + 6]
                candidate = ":".join(f"{b:02x}" for b in mac_bytes)
                # Samba and others report an all-zero unit ID; storing it
                # would merge distinct hosts into one device.
                if is_valid_mac(candidate):
                    mac_address = candidate

            return DiscoveredDevice(
                ip_addresses=[ip],
                mac_address=mac_address,
                name=computer_name or f"NetBIOS Host ({ip})",
                device_type="Windows/SMB Host",
                discovered_by=["netbios"],
                first_seen=datetime.now().isoformat(),
                last_seen=datetime.now().isoformat(),
                netbios_data={
                    "computer_name": computer_name,
                    "workgroup": workgroup,
                    "names": names,
                    "services": services,
                    "mac_address": mac_address,
                },
            )

        except Exception as e:
            logger.debug(f"NetBIOS parse error for {ip}: {e}")
            return None
