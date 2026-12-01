"""Passive NetBIOS name service listener (NetBIOSPassiveListener)."""

import threading
import time
from datetime import datetime
from typing import Dict, List, Optional

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import is_valid_mac, validate_interface, validate_timeout
from oida.utils.ics_logger import get_module_logger
from oida.utils.lazy_import import lazy_import


_scapy_all = lazy_import("scapy.all", "discovery")

_scapy_netbios = lazy_import("scapy.layers.netbios", "discovery")

logger = get_module_logger(__name__)


class NetBIOSPassiveListener:
    """Passive NetBIOS traffic listener.

    Listens for NetBIOS broadcasts on UDP 137/138 to discover:
    - Windows hosts via name registrations
    - Workgroups and domains
    - Browser announcements and elections
    - File servers and domain controllers

    NetBIOS uses:
    - UDP 137: Name Service (NBNS) - name registrations, queries
    - UDP 138: Datagram Service (NBDS) - browser announcements

    Usage:
        # Live capture
        listener = NetBIOSPassiveListener(interface="eth0", timeout=60)
        devices = listener.scan()

        # Testing - feed packets directly
        listener = NetBIOSPassiveListener(interface="eth0")
        listener.feed_packet(mock_netbios_packet)
    """

    PROTOCOL_NAME = "netbios-passive"
    BPF_FILTER = "udp port 137 or udp port 138"

    NETBIOS_NS_PORT = 137
    NETBIOS_DGM_PORT = 138

    # NetBIOS suffix types (same as NetBIOSScanner)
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

    # NetBIOS Name Service opcodes
    NB_OPCODES = {
        0: "Query",
        5: "Registration",
        6: "Release",
        7: "WACK",
        8: "Refresh",
    }

    # Browser command types (for NBDS port 138)
    BROWSER_COMMANDS = {
        0x01: "Host Announcement",
        0x02: "Request Announcement",
        0x08: "Browser Election",
        0x09: "Get Backup List Request",
        0x0A: "Get Backup List Response",
        0x0B: "Become Backup Browser",
        0x0C: "Domain/Workgroup Announcement",
        0x0D: "Master Announcement",
        0x0E: "Reset State",
        0x0F: "Local Master Announcement",
    }

    def __init__(
        self,
        interface: str,
        timeout: int = 60,
    ):
        self.interface = validate_interface(interface)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self.workgroups: Dict[str, List[str]] = {}  # workgroup -> list of hosts
        self._lock = threading.Lock()

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Run discovery via live capture."""
        return self._live_capture()

    def _live_capture(self) -> Dict[str, DiscoveredDevice]:
        """Capture NetBIOS from live interface."""
        if not _scapy_all.is_available:
            logger.debug("NetBIOS: scapy not available")
            return {}
        scapy = _scapy_all()
        AsyncSniffer, conf = scapy.AsyncSniffer, scapy.conf

        conf.verb = 0
        logger.debug(f"NetBIOS: Listening on {self.interface} for {self.timeout}s")

        sniffer = AsyncSniffer(
            iface=self.interface,
            filter=self.BPF_FILTER,
            prn=self._safe_process_packet,
            store=False,
        )

        sniffer.start()
        time.sleep(self.timeout)
        sniffer.stop()

        logger.debug(
            f"NetBIOS: {len(self.discovered_devices)} devices, {len(self.workgroups)} workgroups"
        )
        return self.discovered_devices

    def _safe_process_packet(self, packet) -> None:
        """Wrapper with error handling."""
        try:
            self._process_packet(packet)
        except Exception as e:
            logger.debug(f"NetBIOS packet error: {e}")

    def feed_packet(self, packet) -> None:
        """Feed a single packet for testing."""
        self._safe_process_packet(packet)

    def feed_packets(self, packets) -> Dict[str, DiscoveredDevice]:
        """Feed multiple packets and return discovered devices."""
        for pkt in packets:
            self._safe_process_packet(pkt)
        return self.discovered_devices

    def _process_packet(self, packet) -> None:
        """Process captured NetBIOS packet using scapy's native layers."""
        if not _scapy_all.is_available or not _scapy_netbios.is_available:
            return
        scapy = _scapy_all()
        IP, UDP, Ether = scapy.IP, scapy.UDP, scapy.Ether
        nb = _scapy_netbios()
        NBNSHeader = nb.NBNSHeader
        NBNSQueryResponse = nb.NBNSQueryResponse
        NBNSRegistrationRequest = nb.NBNSRegistrationRequest
        NBNSNodeStatusResponse = nb.NBNSNodeStatusResponse
        NBTDatagram = nb.NBTDatagram

        if IP not in packet or UDP not in packet:
            return

        src_ip = packet[IP].src
        dport = packet[UDP].dport
        sport = packet[UDP].sport

        # Extract MAC from Ethernet layer if available
        src_mac = ""
        if Ether in packet:
            src_mac = packet[Ether].src

        # Skip if not NetBIOS ports
        if dport not in [137, 138] and sport not in [137, 138]:
            return

        # Port 137: Name Service - try scapy's native layers
        if dport == 137 or sport == 137:
            if NBNSNodeStatusResponse in packet:
                self._process_node_status_response(packet, src_ip, src_mac)
            elif NBNSQueryResponse in packet:
                self._process_query_response(packet, src_ip, src_mac)
            elif NBNSRegistrationRequest in packet:
                self._process_registration(packet, src_ip, src_mac)
            elif NBNSHeader in packet:
                # Generic NBNS packet - check opcode
                self._process_nbns_header(packet, src_ip)

        # Port 138: Datagram Service
        elif dport == 138 or sport == 138:
            if NBTDatagram in packet:
                self._process_nbt_datagram(packet, src_ip)

    def _process_registration(self, packet, src_ip: str, src_mac: str = "") -> None:
        """Process NBNSRegistrationRequest using scapy's native layer."""
        try:
            from scapy.layers.netbios import NBNSRegistrationRequest

            reg = packet[NBNSRegistrationRequest]
            name = reg.QUESTION_NAME.decode("ascii", errors="ignore").strip()
            suffix = self._decode_scapy_suffix(reg.SUFFIX if hasattr(reg, "SUFFIX") else 0x00)

            self._add_netbios_device(
                src_ip=src_ip,
                src_mac=src_mac,
                name=name,
                suffix=suffix,
                registration=True,
            )

        except Exception as e:
            logger.debug(f"NetBIOS registration parse error: {e}")

    def _process_query_response(self, packet, src_ip: str, src_mac: str = "") -> None:
        """Process NBNSQueryResponse using scapy's native layer."""
        try:
            from scapy.layers.netbios import NBNSQueryResponse

            resp = packet[NBNSQueryResponse]
            name = resp.RR_NAME.decode("ascii", errors="ignore").strip()
            suffix = self._decode_scapy_suffix(resp.SUFFIX if hasattr(resp, "SUFFIX") else 0x00)

            # Extract IP from ADDR_ENTRY if available
            ip_addr = src_ip
            if hasattr(resp, "ADDR_ENTRY") and resp.ADDR_ENTRY:
                for entry in resp.ADDR_ENTRY:
                    if hasattr(entry, "NB_ADDRESS"):
                        ip_addr = str(entry.NB_ADDRESS)
                        break

            self._add_netbios_device(
                src_ip=src_ip,
                src_mac=src_mac,
                name=name,
                suffix=suffix,
                ip_from_response=ip_addr,
            )

        except Exception as e:
            logger.debug(f"NetBIOS query response parse error: {e}")

    def _process_node_status_response(self, packet, src_ip: str, src_mac: str = "") -> None:
        """Process NBNSNodeStatusResponse using scapy's native layer."""
        try:
            from scapy.layers.netbios import NBNSNodeStatusResponse

            resp = packet[NBNSNodeStatusResponse]
            names = []
            computer_name = None
            workgroup = None

            # Parse NODE_NAME entries
            if hasattr(resp, "NODE_NAME") and resp.NODE_NAME:
                for node in resp.NODE_NAME:
                    node_name = node.NETBIOS_NAME.decode("ascii", errors="ignore").strip()
                    suffix = self._decode_scapy_suffix(
                        node.SUFFIX if hasattr(node, "SUFFIX") else 0x00
                    )

                    # Check if group flag is set
                    flags = node.NAME_FLAGS if hasattr(node, "NAME_FLAGS") else 0
                    # scapy's NAME_FLAGS is the high byte of NB_FLAGS: G bit is 0x80
                    is_group = bool(flags & 0x80)

                    suffix_desc = self.SUFFIX_TYPES.get(suffix, f"Unknown (0x{suffix:02X})")

                    names.append(
                        {
                            "name": node_name,
                            "suffix": suffix,
                            "suffix_desc": suffix_desc,
                            "is_group": is_group,
                        }
                    )

                    if suffix == 0x00 and not is_group and not computer_name:
                        computer_name = node_name
                    if suffix == 0x00 and is_group:
                        workgroup = node_name

            # Get MAC address - prefer from protocol, fall back to Ethernet layer
            mac_address = None
            # An all-zero unit ID (Samba) must not become the device key.
            if hasattr(resp, "MAC_ADDRESS") and is_valid_mac(str(resp.MAC_ADDRESS or "")):
                mac_address = resp.MAC_ADDRESS
            elif src_mac and is_valid_mac(src_mac):
                mac_address = src_mac

            with self._lock:
                # Use MAC as key if available, otherwise fall back to IP
                device_key = mac_address if mac_address else f"netbios:{src_ip}"

                if device_key not in self.discovered_devices:
                    device = DiscoveredDevice(
                        mac_address=mac_address or "",
                        ip_addresses=[src_ip],
                        name=computer_name or f"NetBIOS Host ({src_ip})",
                        manufacturer="",
                        model="",
                        device_type="Windows/SMB Host",
                        discovered_by=["netbios-passive"],
                        first_seen=datetime.now().isoformat(),
                        last_seen=datetime.now().isoformat(),
                    )

                    device.netbios_data = {
                        "computer_name": computer_name,
                        "workgroup": workgroup,
                        "names": names,
                        "mac_address": mac_address,
                    }

                    self.discovered_devices[device_key] = device

                    if workgroup:
                        self.workgroups.setdefault(workgroup, []).append(src_ip)

                    logger.debug(f"NetBIOS: {src_ip} = {computer_name} in {workgroup}")
                else:
                    self.discovered_devices[device_key].last_seen = datetime.now().isoformat()

        except Exception as e:
            logger.debug(f"NetBIOS node status parse error: {e}")

    def _process_nbns_header(self, packet, src_ip: str) -> None:
        """Process generic NBNSHeader for other packet types."""
        try:
            from scapy.layers.netbios import NBNSHeader

            hdr = packet[NBNSHeader]
            opcode = hdr.OPCODE if hasattr(hdr, "OPCODE") else 0
            is_response = hdr.RESPONSE if hasattr(hdr, "RESPONSE") else 0

            # Log for debugging
            logger.debug(f"NetBIOS: {src_ip} NBNS opcode={opcode} response={is_response}")

        except Exception as e:
            logger.debug(f"NetBIOS header parse error: {e}")

    def _add_netbios_device(
        self,
        src_ip: str,
        name: str,
        suffix: int,
        registration: bool = False,
        ip_from_response: Optional[str] = None,
        src_mac: str = "",
    ) -> None:
        """Add or update a NetBIOS device."""
        if not name:
            return

        suffix_desc = self.SUFFIX_TYPES.get(suffix, f"Unknown (0x{suffix:02X})")

        # The NBNS answer record (ADDR_ENTRY.NB_ADDRESS) can advertise an IP
        # that differs from the packet source - e.g. a WINS server answering on
        # behalf of another host - so track both.
        ip_addresses = [src_ip]
        if ip_from_response and ip_from_response not in ip_addresses:
            ip_addresses.append(ip_from_response)

        with self._lock:
            # Use MAC as key if available, otherwise fall back to IP
            device_key = src_mac if src_mac else f"netbios:{src_ip}"

            if device_key not in self.discovered_devices:
                device = DiscoveredDevice(
                    mac_address=src_mac,
                    ip_addresses=ip_addresses,
                    name=name,
                    manufacturer="",
                    model="",
                    device_type="Windows/SMB Host",
                    discovered_by=["netbios-passive"],
                    first_seen=datetime.now().isoformat(),
                    last_seen=datetime.now().isoformat(),
                )

                device.netbios_data = {
                    "computer_name": name if suffix == 0x00 else None,
                    "workgroup": name if suffix == 0x00 else None,
                    "names": [{"name": name, "suffix": suffix, "suffix_desc": suffix_desc}],
                    "services": [suffix_desc] if suffix in [0x20, 0x1B, 0x1C, 0x1D] else [],
                    "registration": registration,
                }

                self.discovered_devices[device_key] = device
                action = "registered" if registration else "found"
                logger.debug(f"NetBIOS: {src_ip} {action} '{name}' ({suffix_desc})")
            else:
                device = self.discovered_devices[device_key]
                device.last_seen = datetime.now().isoformat()
                # Merge any newly observed IPs (e.g. the answer-record address)
                for ip in ip_addresses:
                    if ip and ip not in device.ip_addresses:
                        device.ip_addresses.append(ip)
                # Add new name if not already present
                if device.netbios_data is None:
                    device.netbios_data = {}
                name_entry = {"name": name, "suffix": suffix, "suffix_desc": suffix_desc}
                if name_entry not in device.netbios_data.get("names", []):
                    device.netbios_data.setdefault("names", []).append(name_entry)

    def _process_nbt_datagram(self, packet, src_ip: str) -> None:
        """Process NBTDatagram using scapy's native layer."""
        try:
            from scapy.layers.netbios import NBTDatagram

            dgm = packet[NBTDatagram]

            # Get source and destination names from scapy
            source_name = ""
            if hasattr(dgm, "SourceName") and dgm.SourceName:
                source_name = dgm.SourceName.decode("ascii", errors="ignore").strip()

            dest_name = ""
            if hasattr(dgm, "DestinationName") and dgm.DestinationName:
                dest_name = dgm.DestinationName.decode("ascii", errors="ignore").strip()

            # Get suffix (encoded, needs decoding)
            suffix = self._decode_scapy_suffix(dgm.SUFFIX1 if hasattr(dgm, "SUFFIX1") else 0x00)

            if source_name:
                self._add_netbios_device(
                    src_ip=src_ip,
                    name=source_name,
                    suffix=suffix,
                )

            logger.debug(f"NetBIOS: Datagram from {source_name} to {dest_name} ({src_ip})")

        except Exception as e:
            logger.debug(f"NetBIOS datagram parse error: {e}")

    def _decode_scapy_suffix(self, encoded_suffix) -> int:
        """Decode NetBIOS encoded suffix from scapy.

        Scapy stores the suffix in NetBIOS encoded form where each nibble
        is stored as (nibble + ord('A')). So 0x00 becomes 'AA' (0x4141),
        and 0x20 becomes 'CA' (0x4341).
        """
        if isinstance(encoded_suffix, int):
            if encoded_suffix > 0xFF:
                # Encoded form - decode it
                high = (encoded_suffix >> 8) & 0xFF
                low = encoded_suffix & 0xFF
                return ((high - ord("A")) << 4) | (low - ord("A"))
            # Already decoded (single byte)
            return encoded_suffix
        return 0x00
