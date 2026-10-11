"""Passive MAC discovery from any Ethernet traffic (EthernetPassiveListener)."""

import threading
from datetime import datetime
from typing import Dict

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import (
    is_valid_mac,
    lookup_mac_vendor,
    normalize_ipv6,
    normalize_mac,
)
from oida.utils.ics_logger import get_module_logger
from oida.utils.lazy_import import lazy_import
from oida.protocols.discovery.passive.sniffer import ResilientSniffer


_scapy_all = lazy_import("scapy.all", "discovery")

logger = get_module_logger(__name__)


class EthernetPassiveListener:
    """Passive Ethernet traffic listener.

    Captures ANY Ethernet frame and extracts source MAC addresses.
    Discovers devices that may not respond to ARP or specific protocols
    but are generating traffic on the network.

    Usage:
        # Live capture
        listener = EthernetPassiveListener(interface="eth0", timeout=30)
        devices = listener.scan()

        # Testing - feed packets directly
        listener = EthernetPassiveListener(interface="eth0")
        listener.feed_packet(mock_packet)
    """

    PROTOCOL_NAME = "ethernet-passive"
    BPF_FILTER = None  # Capture all Ethernet frames

    def __init__(
        self,
        interface: str,
        timeout: int = 30,
        nxc_logger=None,
    ):
        from oida.protocols.discovery.netutil import validate_interface, validate_timeout

        _scapy_all()  # Ensure scapy is available
        self.interface = validate_interface(interface)

        self.timeout = validate_timeout(timeout)
        self.nxc_logger = nxc_logger
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()
        self._packet_count = 0
        # VLAN detection
        self._vlan_ids: set = set()
        self._vlan_warned = False

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Run discovery via live capture."""
        return self._live_capture()

    def _live_capture(self) -> Dict[str, DiscoveredDevice]:
        """Passively listen for any Ethernet traffic with interface recovery."""
        logger.debug(f"Passive Ethernet: Listening on {self.interface} for {self.timeout}s")

        sniffer = ResilientSniffer(
            interface=self.interface,
            packet_handler=self._safe_process_packet,
            timeout=self.timeout,
            bpf_filter=self.BPF_FILTER,
            nxc_logger=self.nxc_logger,
        )
        recoveries = sniffer.run()

        if recoveries > 0:
            logger.info(f"Passive Ethernet: Recovered from {recoveries} interface error(s)")

        logger.debug(
            f"Passive Ethernet: {len(self.discovered_devices)} MACs from {self._packet_count} packets"
        )

        self._report_vlans()
        return self.discovered_devices

    def _report_vlans(self) -> None:
        """Report all VLANs seen (excludes VLAN 0 which is priority-only tagging)."""
        real_vlans = {v for v in self._vlan_ids if v != 0}
        if real_vlans:
            vlans_str = ", ".join(str(v) for v in sorted(real_vlans))
            warn_msg = f"VLAN IDs seen: {vlans_str}"
            logger.warning(warn_msg)
            if self.nxc_logger:
                self.nxc_logger.warning(warn_msg)

    def _safe_process_packet(self, packet) -> None:
        """Wrapper with error handling for packet processing."""
        try:
            if self.should_process_packet(packet):
                self.process_packet(packet)
        except Exception as e:
            logger.debug(f"Ethernet packet parse error: {e}")

    def should_process_packet(self, packet) -> bool:
        """Check if packet has Ethernet layer."""
        from scapy.all import Ether

        return Ether in packet

    def process_packet(self, packet) -> None:
        """Extract source MAC from any Ethernet frame, detect VLAN tags."""
        from scapy.all import Ether, IP, IPv6, Dot1Q

        self._packet_count += 1
        ether = packet[Ether]
        src_mac = normalize_mac(ether.src)

        # Check for 802.1Q VLAN tags
        if Dot1Q in packet:
            vlan_id = packet[Dot1Q].vlan
            # VLAN 0 is "priority tagging only" (802.1Q) - not a real VLAN, skip warning
            if vlan_id == 0:
                logger.debug("Priority-tagged traffic detected (VLAN 0)")
            elif vlan_id not in self._vlan_ids:
                self._vlan_ids.add(vlan_id)
                if not self._vlan_warned:
                    self._vlan_warned = True
                    warn_msg = f"VLAN TAGGED TRAFFIC on {self.interface} (VLAN {vlan_id}) - trunk port or VLAN leak?"
                    logger.warning(warn_msg)
                    if self.nxc_logger:
                        self.nxc_logger.warning(warn_msg)
                else:
                    logger.debug(f"Additional VLAN detected: {vlan_id}")

        # Skip broadcast/multicast/invalid MACs (is_valid_mac handles all these)
        if not is_valid_mac(src_mac):
            return

        # Try to extract IP if present
        ip_addr = None
        if IP in packet:
            ip_addr = packet[IP].src
        elif IPv6 in packet:
            ip_addr = packet[IPv6].src

        with self._lock:
            if src_mac in self.discovered_devices:
                device = self.discovered_devices[src_mac]
                device.last_seen = datetime.now().isoformat()
                # Add new IP if not already known (normalize IPv6 to prevent duplicates)
                if ip_addr:
                    normalized_ip = normalize_ipv6(ip_addr) if ":" in ip_addr else ip_addr
                    existing_normalized = [
                        normalize_ipv6(x) if ":" in x else x for x in device.ip_addresses
                    ]
                    if normalized_ip not in existing_normalized:
                        device.ip_addresses.append(normalized_ip)
                        logger.debug(f"Passive Ethernet: {src_mac} +IP {normalized_ip}")
                return

            vendor = lookup_mac_vendor(src_mac)
            # Normalize IPv6 address if present
            if ip_addr:
                normalized_ip = normalize_ipv6(ip_addr) if ":" in ip_addr else ip_addr
            else:
                normalized_ip = None
            device = DiscoveredDevice(
                mac_address=src_mac,
                ip_addresses=[normalized_ip] if normalized_ip else [],
                manufacturer=vendor if vendor != "Unknown" else "",
                discovered_by=["ethernet-passive"],
                first_seen=datetime.now().isoformat(),
                last_seen=datetime.now().isoformat(),
            )

            self.discovered_devices[src_mac] = device
            ip_str = f" ({normalized_ip})" if normalized_ip else ""
            logger.debug(f"Passive Ethernet: {src_mac}{ip_str}")

    # Testing API
    def feed_packet(self, packet) -> None:
        """Feed single packet for testing."""
        self._safe_process_packet(packet)

    def feed_packets(self, packets) -> Dict[str, DiscoveredDevice]:
        """Feed multiple packets, return results."""
        for pkt in packets:
            self._safe_process_packet(pkt)
        return self.discovered_devices
