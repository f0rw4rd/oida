"""Passive IPv6 traffic monitoring (IPv6PassiveListener): RA, NA, NS, DAD."""

from datetime import datetime
from typing import Dict

from oida.protocols.discovery.listener_base import PassiveListenerBase
from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import normalize_ipv6
from oida.utils.ics_logger import get_module_logger


logger = get_module_logger(__name__)


class IPv6PassiveListener(PassiveListenerBase):
    """Comprehensive passive IPv6 traffic listener.

    Captures ALL IPv6 traffic to discover hosts:
    - Router Advertisements (RA) - routers announcing themselves
    - Neighbor Advertisements (NA) - devices responding
    - Neighbor Solicitations (NS) - devices querying (including DAD)
    - DHCPv6 - devices requesting addresses
    - Any IPv6 traffic - learn from src/dst addresses

    Usage:
        # Live capture
        listener = IPv6PassiveListener(interface="eth0", timeout=30)
        devices = listener.scan()

        # Testing - feed packets directly
        listener = IPv6PassiveListener(interface="eth0")
        listener.feed_packet(mock_ipv6_packet)

    Reference: IPv6 - The Forgotten OT Attack Surface
    """

    PROTOCOL_NAME = "ipv6-passive"
    BPF_FILTER = "ip6"

    def should_process_packet(self, packet) -> bool:
        """Check if packet is an IPv6 packet."""
        from scapy.all import IPv6

        return IPv6 in packet

    def process_packet(self, packet) -> None:
        """Process any IPv6 packet"""
        try:
            from scapy.all import IPv6, Ether, ICMPv6ND_RA, ICMPv6ND_NA, ICMPv6ND_NS

            if IPv6 not in packet:
                return

            ipv6 = packet[IPv6]
            src = ipv6.src

            # Get MAC if available
            mac = ""
            if Ether in packet:
                mac = packet[Ether].src

            # Skip multicast/unspecified sources
            if src.startswith("ff") or src == "::":
                # But check for DAD (NS with :: source)
                if ICMPv6ND_NS in packet and src == "::":
                    self._process_dad(packet)
                return

            # Determine discovery method based on packet type
            discovery_method = "ipv6-traffic"
            is_router = False
            extra_info = {}

            if ICMPv6ND_RA in packet:
                discovery_method = "ipv6-ra"
                is_router = True
                ra = packet[ICMPv6ND_RA]
                extra_info = {
                    "router_lifetime": ra.routerlifetime,
                    "hop_limit": ra.chlim,
                }
            elif ICMPv6ND_NA in packet:
                discovery_method = "ipv6-na"
                na = packet[ICMPv6ND_NA]
                extra_info = {
                    "target": na.tgt,
                    "router_flag": bool(na.R),
                }
                is_router = bool(na.R)
            elif ICMPv6ND_NS in packet:
                discovery_method = "ipv6-ns"

            self._add_device(src, mac, discovery_method, is_router, extra_info)

        except Exception as e:
            logger.debug(f"IPv6 packet parse error: {e}")

    def _process_dad(self, packet) -> None:
        """Process DAD Neighbor Solicitation (source is ::)"""
        try:
            from scapy.all import ICMPv6ND_NS, Ether

            ns = packet[ICMPv6ND_NS]
            target_addr = ns.tgt

            mac = ""
            if Ether in packet:
                mac = packet[Ether].src

            self._add_device(
                target_addr, mac, "ipv6-dad", is_router=False, extra_info={"dad_detected": True}
            )

        except Exception as e:
            logger.debug(f"DAD parse error: {e}")

    def _add_device(
        self,
        ipv6_addr: str,
        mac: str,
        discovery_method: str,
        is_router: bool = False,
        extra_info: Dict = None,
    ) -> None:
        """Add or update discovered device"""
        if not ipv6_addr or ipv6_addr.startswith("ff"):
            return

        # Normalize IPv6 address to prevent duplicates
        ipv6_addr = normalize_ipv6(ipv6_addr)

        with self._lock:
            # Key by MAC if available, otherwise by IPv6
            key = mac if mac else ipv6_addr

            if key in self.discovered_devices:
                device = self.discovered_devices[key]
                device.last_seen = datetime.now().isoformat()
                # Add IPv6 if not already known (compare normalized)
                existing_normalized = [normalize_ipv6(x) for x in device.ip_addresses]
                if ipv6_addr not in existing_normalized:
                    device.ip_addresses.append(ipv6_addr)
                    if device.ipv6_data:
                        device.ipv6_data.setdefault("addresses", []).append(ipv6_addr)
                return

            device = DiscoveredDevice(
                mac_address=mac,
                ip_addresses=[ipv6_addr],
                discovered_by=[discovery_method],
                first_seen=datetime.now().isoformat(),
                last_seen=datetime.now().isoformat(),
                device_type="Router" if is_router else "",
                ipv6_data={
                    "addresses": [ipv6_addr],
                    "discovery_method": discovery_method,
                    "is_router": is_router,
                    **(extra_info or {}),
                },
            )

            # Check if EUI-64 format
            if "ff:fe" in ipv6_addr.lower():
                device.ipv6_data["eui64_format"] = True

            self.discovered_devices[key] = device
            logger.debug(f"IPv6 {discovery_method}: {ipv6_addr} ({mac or 'no MAC'})")
