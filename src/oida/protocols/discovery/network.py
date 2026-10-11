"""Network name-service scanners.

Contains:
- LLMNRScanner: LLMNR (Windows local name resolution)
- NetBIOSScanner: NetBIOS name service discovery
"""

import socket
import struct
import threading
import time
from datetime import datetime
from typing import Dict, Optional, Set

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import (
    bind_socket_to_interface,
    create_udp_socket,
    get_all_broadcast_addresses,
    get_interface_ip,
    get_interface_network,
    validate_interface,
    validate_subnet,
    validate_timeout,
)
from oida.utils.rate_limiter import sendto
from oida.utils.ics_logger import get_module_logger


logger = get_module_logger(__name__)


class LLMNRScanner:
    """LLMNR (Link-Local Multicast Name Resolution) scanner

    Microsoft's alternative to mDNS for local name resolution.
    Multicast address: 224.0.0.252:5355 (IPv4)
    """

    LLMNR_MULTICAST_ADDR = "224.0.0.252"
    LLMNR_PORT = 5355

    def __init__(self, interface: str, subnet: Optional[str] = None, timeout: int = 10):
        self.interface = validate_interface(interface)
        self.subnet = validate_subnet(subnet)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Send LLMNR queries to discover Windows hosts"""
        try:
            # Get hosts to query from subnet
            target_subnet = self.subnet
            if not target_subnet:
                target_subnet = get_interface_network(self.interface)

            if target_subnet:
                # Active: Query each host individually
                self._active_scan(target_subnet)

            # Also do passive listening for LLMNR traffic
            self._passive_listen()

            logger.info(f"LLMNR found {len(self.discovered_devices)} devices")

        except Exception as e:
            logger.error(f"LLMNR error: {e}")

        return self.discovered_devices

    def _passive_listen(self) -> None:
        """Listen for LLMNR queries/responses on multicast"""
        # Get interface IP for multicast membership
        iface_ip = get_interface_ip(self.interface)
        if not iface_ip:
            logger.debug(f"LLMNR: Could not get IP for {self.interface}, skipping passive")
            return

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.settimeout(2.0)

                # Bind to interface - prefer SO_BINDTODEVICE, fall back to IP
                if bind_socket_to_interface(sock, self.interface):
                    try:
                        sock.bind(("", self.LLMNR_PORT))
                    except OSError:
                        sock.bind(("", 0))
                else:
                    try:
                        sock.bind((iface_ip, self.LLMNR_PORT))
                    except OSError:
                        sock.bind((iface_ip, 0))

                # Join multicast group on specific interface
                try:
                    mreq = socket.inet_aton(self.LLMNR_MULTICAST_ADDR) + socket.inet_aton(iface_ip)
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                except OSError as e:
                    # Multicast join may fail on some interfaces
                    logger.debug(f"LLMNR: IP_ADD_MEMBERSHIP join failed: {e}")

                start_time = time.time()
                while time.time() - start_time < min(self.timeout, 5):
                    try:
                        data, addr = sock.recvfrom(1024)
                        self._parse_llmnr_response(data, addr[0])
                    except TimeoutError:
                        continue
                    except OSError:
                        pass  # Network error during receive
            finally:
                sock.close()

        except Exception as e:
            logger.debug(f"LLMNR passive listen error: {e}")

    def _active_scan(self, subnet: str) -> None:
        """Send LLMNR queries to hosts in subnet"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.settimeout(0.5)

                # Try to bind to interface
                try:
                    sock.setsockopt(
                        socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.interface.encode()
                    )
                except (OSError, AttributeError) as e:
                    logger.debug(
                        f"sock.setsockopt(: {e}"
                    )  # SO_BINDTODEVICE may not be available or permitted

                # Build LLMNR queries using Scapy's DNS layer
                from scapy.layers.dns import DNS, DNSQR

                transaction_id = 0x1234

                # Query for "WPAD" (common Windows name)
                query = DNS(
                    id=transaction_id,
                    qr=0,
                    rd=0,
                    qd=DNSQR(qname="WPAD", qtype="A", qclass="IN"),
                )
                sendto(sock, bytes(query), (self.LLMNR_MULTICAST_ADDR, self.LLMNR_PORT))

                # Also query for common hostnames with delays for OT safety
                common_names = ["WORKSTATION", "DESKTOP", "SERVER", "PC"]
                for name in common_names:
                    # 200ms delay between queries to avoid packet bursts
                    time.sleep(0.2)
                    query = DNS(
                        id=transaction_id,
                        qr=0,
                        rd=0,
                        qd=DNSQR(qname=name, qtype="A", qclass="IN"),
                    )
                    sendto(sock, bytes(query), (self.LLMNR_MULTICAST_ADDR, self.LLMNR_PORT))

                # Collect responses
                start_time = time.time()
                while time.time() - start_time < min(self.timeout, 5):
                    try:
                        data, addr = sock.recvfrom(1024)
                        self._parse_llmnr_response(data, addr[0])
                    except TimeoutError:
                        continue
                    except OSError:
                        pass  # Network error during receive
            finally:
                sock.close()

        except Exception as e:
            logger.debug(f"LLMNR active scan error: {e}")

    def _parse_llmnr_response(self, data: bytes, ip: str) -> None:
        """Parse LLMNR response packet using Scapy's DNS layer"""
        try:
            from scapy.layers.dns import DNS

            if len(data) < 12:
                return

            dns_resp = DNS(data)

            transaction_id = dns_resp.id
            is_response = bool(dns_resp.qr)

            # Extract name from query section or answer section
            name = ""
            if dns_resp.qd:
                qname = dns_resp.qd.qname
                if isinstance(qname, bytes):
                    name = qname.decode("ascii", errors="ignore").rstrip(".")
                else:
                    name = str(qname).rstrip(".")

            if name and ip:
                llmnr_data = {
                    "name": name,
                    "is_response": is_response,
                    "transaction_id": transaction_id,
                }

                with self._lock:
                    if ip not in self.discovered_devices:
                        device = DiscoveredDevice(
                            ip_addresses=[ip],
                            name=name,
                            discovered_by=["llmnr"],
                            first_seen=datetime.now().isoformat(),
                            last_seen=datetime.now().isoformat(),
                            llmnr_data=llmnr_data,
                        )
                        self.discovered_devices[ip] = device
                    else:
                        device = self.discovered_devices[ip]
                        device.llmnr_data = llmnr_data
                        if not device.name:
                            device.name = name
                        device.last_seen = datetime.now().isoformat()
                        if "llmnr" not in device.discovered_by:
                            device.discovered_by.append("llmnr")

        except Exception as e:
            logger.debug(f"Error parsing LLMNR response: {e}")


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

    def _parse_nbstat_response(self, data: bytes, ip: str) -> Optional[DiscoveredDevice]:
        """Parse NetBIOS Node Status response"""
        try:
            if len(data) < 57:  # Minimum valid response
                return None

            # Skip header (12 bytes) and question echo
            offset = 12

            # Skip question section (find the null terminator)
            while offset < len(data) and data[offset] != 0:
                offset += data[offset] + 1
            offset += 1  # Skip null
            offset += 4  # Skip QTYPE and QCLASS

            # Answer section
            if offset + 12 > len(data):
                return None

            # Skip answer name, type, class, ttl, rdlength
            while offset < len(data) and data[offset] != 0:
                offset += data[offset] + 1
            offset += 1  # Skip null
            offset += 10  # Skip type(2) + class(2) + ttl(4) + rdlength(2)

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
                mac_address = ":".join(f"{b:02x}" for b in mac_bytes)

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
