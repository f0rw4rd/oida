"""Passive ARP traffic monitoring (ARPPassiveListener)."""

import threading
from datetime import datetime
from typing import Dict

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import is_valid_mac, normalize_mac
from oida.utils.ics_logger import get_module_logger
from oida.utils.lazy_import import lazy_import
from oida.protocols.discovery.passive.sniffer import ResilientSniffer


_scapy_all = lazy_import("scapy.all", "discovery")

logger = get_module_logger(__name__)


class ARPPassiveListener:
    """Passive ARP traffic listener.

    Captures ARP requests and replies to discover devices without sending probes.

    Usage:
        # Live capture
        listener = ARPPassiveListener(interface="eth0", timeout=30)
        devices = listener.scan()

        # Testing - feed packets directly
        listener = ARPPassiveListener(interface="eth0")
        listener.feed_packet(mock_arp_packet)
    """

    PROTOCOL_NAME = "arp-passive"
    BPF_FILTER = "arp"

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

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Run discovery via live capture."""
        return self._live_capture()

    def _live_capture(self) -> Dict[str, DiscoveredDevice]:
        """Passively listen for ARP traffic with interface recovery."""
        logger.debug(f"Passive ARP: Listening on {self.interface} for {self.timeout}s")

        sniffer = ResilientSniffer(
            interface=self.interface,
            packet_handler=self._safe_process_packet,
            timeout=self.timeout,
            bpf_filter=self.BPF_FILTER,
            nxc_logger=self.nxc_logger,
        )
        recoveries = sniffer.run()

        if recoveries > 0:
            logger.info(f"Passive ARP: Recovered from {recoveries} interface error(s)")

        logger.debug(f"Passive ARP: {len(self.discovered_devices)} devices detected")
        return self.discovered_devices

    def _safe_process_packet(self, packet) -> None:
        """Wrapper with error handling for packet processing."""
        try:
            if self.should_process_packet(packet):
                self.process_packet(packet)
        except Exception as e:
            logger.debug(f"ARP packet parse error: {e}")

    def should_process_packet(self, packet) -> bool:
        """Check if packet is an ARP packet."""
        from scapy.all import ARP

        return ARP in packet

    def process_packet(self, packet) -> None:
        """Process ARP request or reply."""
        from scapy.all import ARP

        arp = packet[ARP]

        # Get sender info (both requests and replies reveal the sender)
        src_ip = arp.psrc
        src_mac = normalize_mac(arp.hwsrc)

        # Determine ARP operation type for discovery reason
        arp_op = "request" if arp.op == 1 else "reply" if arp.op == 2 else f"op{arp.op}"

        # Skip empty/broadcast/invalid MACs
        if not src_ip or src_ip == "0.0.0.0":
            return
        if not is_valid_mac(src_mac):
            return

        with self._lock:
            if src_mac in self.discovered_devices:
                # Update last seen
                self.discovered_devices[src_mac].last_seen = datetime.now().isoformat()
                return

            device = DiscoveredDevice(
                mac_address=src_mac,
                ip_addresses=[src_ip],
                discovered_by=["arp-passive"],
                discovery_reasons=[f"arp:{arp_op}"],
                first_seen=datetime.now().isoformat(),
                last_seen=datetime.now().isoformat(),
                arp_data={
                    "ip": src_ip,
                    "mac": src_mac,
                    "passive": True,
                },
            )

            self.discovered_devices[src_mac] = device
            logger.debug(f"Passive ARP: {src_ip} ({src_mac})")

    # Testing API
    def feed_packet(self, packet) -> None:
        """Feed single packet for testing."""
        self._safe_process_packet(packet)

    def feed_packets(self, packets) -> Dict[str, DiscoveredDevice]:
        """Feed multiple packets, return results."""
        for pkt in packets:
            self._safe_process_packet(pkt)
        return self.discovered_devices
