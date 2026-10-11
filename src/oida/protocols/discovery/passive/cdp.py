"""Cisco Discovery Protocol passive listener (CDPPassiveListener)."""

import socket
import threading
import time
from datetime import datetime
from typing import Dict, List

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import validate_interface, validate_timeout
from oida.utils.ics_logger import get_module_logger
from oida.utils.lazy_import import lazy_import


_scapy_all = lazy_import("scapy.all", "discovery")

logger = get_module_logger(__name__)


class CDPPassiveListener:
    """CDP (Cisco Discovery Protocol) passive listener.

    Captures CDP frames sent by Cisco network devices.
    CDP uses multicast MAC 01:00:0c:cc:cc:cc on Ethernet.

    Usage:
        # Live capture
        listener = CDPPassiveListener(interface="eth0", timeout=60)
        devices = listener.scan()

        # Testing - feed packets directly
        listener = CDPPassiveListener(interface="eth0")
        listener.feed_packet(mock_cdp_packet)
    """

    PROTOCOL_NAME = "cdp"
    BPF_FILTER = "ether dst 01:00:0c:cc:cc:cc"

    CDP_MULTICAST_MAC = "01:00:0c:cc:cc:cc"
    CDP_ETHERTYPE = 0x2000

    def __init__(self, interface: str, timeout: int = 60):
        _scapy_all()  # Ensure scapy is available
        self.interface = validate_interface(interface)

        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Run discovery via live capture."""
        return self._live_capture()

    def _live_capture(self) -> Dict[str, DiscoveredDevice]:
        """Listen for CDP frames."""
        if not _scapy_all.is_available:
            logger.warning("scapy not available, CDP discovery disabled")
            return self.discovered_devices
        scapy = _scapy_all()
        AsyncSniffer, conf = scapy.AsyncSniffer, scapy.conf

        conf.verb = 0
        logger.debug(f"CDP: Listening for frames on {self.interface} for {self.timeout}s")

        sniffer = None
        try:
            sniffer = AsyncSniffer(
                iface=self.interface,
                filter=self.BPF_FILTER,
                prn=self._safe_process_packet,
                store=False,
            )

            sniffer.start()
            time.sleep(self.timeout)
        except OSError as e:
            logger.debug(f"CDP: Interface error: {e}")
        except Exception as e:
            logger.debug(f"CDP: Sniffer error: {e}")
        finally:
            if sniffer and sniffer.running:
                try:
                    sniffer.stop()
                except OSError as e:
                    logger.debug(f"CDP: sniffer stop error: {e}")

        logger.debug(f"CDP: Found {len(self.discovered_devices)} devices")
        return self.discovered_devices

    def _safe_process_packet(self, packet) -> None:
        """Wrapper with error handling for packet processing."""
        try:
            if self.should_process_packet(packet):
                self.process_packet(packet)
        except Exception as e:
            logger.debug(f"CDP packet error: {e}")

    def should_process_packet(self, packet) -> bool:
        """Check if packet is a CDP frame."""
        from scapy.all import Ether

        if Ether not in packet:
            return False
        return packet[Ether].dst.lower() == self.CDP_MULTICAST_MAC.lower()

    def process_packet(self, packet) -> None:
        """Process CDP frame."""
        self._parse_cdp_frame(packet)

    # Testing API
    def feed_packet(self, packet) -> None:
        """Feed single packet for testing."""
        self._safe_process_packet(packet)

    def feed_packets(self, packets) -> Dict[str, DiscoveredDevice]:
        """Feed multiple packets, return results."""
        for pkt in packets:
            self._safe_process_packet(pkt)
        return self.discovered_devices

    def _parse_cdp_frame(self, packet) -> None:
        """Parse CDP frame using scapy's native CDP layer."""
        try:
            from scapy.all import Ether
            from scapy.contrib.cdp import (
                CDPv2_HDR,
                CDPMsgDeviceID,
                CDPMsgAddr,
                CDPMsgPortID,
                CDPMsgCapabilities,
                CDPMsgSoftwareVersion,
                CDPMsgPlatform,
                CDPMsgNativeVLAN,
                CDPMsgDuplex,
                CDPMsgMgmtAddr,
            )

            src_mac = packet[Ether].src

            # Check for CDPv2 header
            if CDPv2_HDR not in packet:
                return

            cdp_hdr = packet[CDPv2_HDR]
            version = cdp_hdr.vers
            ttl = cdp_hdr.ttl

            cdp_data = {
                "version": version,
                "ttl": ttl,
                "device_id": "",
                "addresses": [],
                "port_id": "",
                "capabilities": "",
                "software_version": "",
                "platform": "",
                "native_vlan": 0,
                "duplex": "",
                "management_addresses": [],
            }

            # Parse CDP TLVs using scapy's layers
            if CDPMsgDeviceID in packet:
                cdp_data["device_id"] = (
                    packet[CDPMsgDeviceID].val.decode("ascii", errors="ignore").rstrip("\x00")
                )

            if CDPMsgAddr in packet:
                cdp_data["addresses"] = self._extract_cdp_addresses(packet[CDPMsgAddr])

            if CDPMsgPortID in packet:
                cdp_data["port_id"] = (
                    packet[CDPMsgPortID].iface.decode("ascii", errors="ignore").rstrip("\x00")
                )

            if CDPMsgCapabilities in packet:
                caps = packet[CDPMsgCapabilities].cap
                cdp_data["capabilities"] = self._parse_cdp_capabilities(caps)

            if CDPMsgSoftwareVersion in packet:
                cdp_data["software_version"] = (
                    packet[CDPMsgSoftwareVersion]
                    .val.decode("ascii", errors="ignore")
                    .rstrip("\x00")
                )

            if CDPMsgPlatform in packet:
                cdp_data["platform"] = (
                    packet[CDPMsgPlatform].val.decode("ascii", errors="ignore").rstrip("\x00")
                )

            if CDPMsgNativeVLAN in packet:
                cdp_data["native_vlan"] = packet[CDPMsgNativeVLAN].vlan

            if CDPMsgDuplex in packet:
                cdp_data["duplex"] = "full" if packet[CDPMsgDuplex].duplex else "half"

            if CDPMsgMgmtAddr in packet:
                cdp_data["management_addresses"] = self._extract_cdp_addresses(
                    packet[CDPMsgMgmtAddr]
                )

            # Create device entry
            ip_addresses = cdp_data["addresses"] + cdp_data["management_addresses"]
            ip_addresses = list(set(ip_addresses))  # Deduplicate

            with self._lock:
                if src_mac not in self.discovered_devices:
                    device = DiscoveredDevice(
                        mac_address=src_mac,
                        ip_addresses=ip_addresses,
                        name=cdp_data["device_id"],
                        manufacturer="Cisco",
                        model=cdp_data["platform"],
                        description=cdp_data["software_version"],
                        device_type=cdp_data["capabilities"],
                        discovered_by=["cdp"],
                        first_seen=datetime.now().isoformat(),
                        last_seen=datetime.now().isoformat(),
                        cdp_data=cdp_data,
                    )
                    self.discovered_devices[src_mac] = device
                else:
                    device = self.discovered_devices[src_mac]
                    device.cdp_data = cdp_data
                    device.last_seen = datetime.now().isoformat()
                    # Update fields
                    if cdp_data["device_id"] and not device.name:
                        device.name = cdp_data["device_id"]
                    if cdp_data["platform"] and not device.model:
                        device.model = cdp_data["platform"]
                    for ip in ip_addresses:
                        if ip not in device.ip_addresses:
                            device.ip_addresses.append(ip)

        except Exception as e:
            logger.debug(f"Error parsing CDP frame: {e}")

    def _extract_cdp_addresses(self, addr_msg) -> List[str]:
        """Extract IP addresses from CDP address message using scapy."""
        addresses = []
        try:
            # CDPMsgAddr has naddr (count) and addr (list of CDPAddrRecord)
            if hasattr(addr_msg, "addr") and addr_msg.addr:
                for addr_record in addr_msg.addr:
                    if hasattr(addr_record, "addr"):
                        # Addr is bytes for IPv4
                        addr_bytes = addr_record.addr
                        if len(addr_bytes) == 4:  # IPv4
                            ip = socket.inet_ntoa(addr_bytes)
                            addresses.append(ip)
        except Exception as e:
            logger.debug(f"CDP: address extraction error: {e}")

        return addresses

    def _parse_cdp_capabilities(self, caps: int) -> str:
        """Parse CDP capabilities bitmask"""
        capabilities = []
        if caps & 0x01:
            capabilities.append("Router")
        if caps & 0x02:
            capabilities.append("Trans-Bridge")
        if caps & 0x04:
            capabilities.append("Source-Route-Bridge")
        if caps & 0x08:
            capabilities.append("Switch")
        if caps & 0x10:
            capabilities.append("Host")
        if caps & 0x20:
            capabilities.append("IGMP")
        if caps & 0x40:
            capabilities.append("Repeater")
        return ", ".join(capabilities) if capabilities else "Unknown"
