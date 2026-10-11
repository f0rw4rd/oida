"""Active ARP scanning for host discovery (ARPScanner)."""

import ipaddress
from datetime import datetime
from typing import Dict, Optional

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import (
    get_interface_network,
    is_valid_mac,
    lookup_mac_vendor,
    normalize_mac,
)
from oida.utils.rate_limiter import scapy_srp
from oida.utils.ics_logger import get_module_logger
from oida.utils.lazy_import import lazy_import


_scapy_all = lazy_import("scapy.all", "discovery")

logger = get_module_logger(__name__)


class ARPScanner:
    """ARP-based host discovery"""

    def __init__(self, interface: str, subnet: Optional[str] = None, timeout: float = 2.0):
        _scapy_all()  # Ensure scapy is available

        self.interface = interface
        self.subnet = subnet
        self.timeout = timeout
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Perform ARP scan on subnet"""
        if not _scapy_all.is_available:
            logger.warning("scapy not available, skipping ARP scan")
            return {}
        scapy = _scapy_all()
        ARP, Ether, conf = scapy.ARP, scapy.Ether, scapy.conf

        # Determine subnet to scan
        target_subnet = self.subnet
        if not target_subnet:
            target_subnet = get_interface_network(self.interface)
            if not target_subnet:
                logger.warning(
                    f"Could not determine subnet for {self.interface}, skipping ARP scan"
                )
                return {}

        # Log target subnet (debug level only)
        try:
            network = ipaddress.IPv4Network(target_subnet, strict=False)
            # Usable-host count without materializing every host just for a
            # debug count (the scan below uses target_subnet directly via pdst).
            usable = network.num_addresses if network.prefixlen >= 31 else network.num_addresses - 2
            logger.debug(f"ARP scanning {target_subnet} ({usable} hosts)")
        except ValueError:
            logger.debug(f"ARP scanning {target_subnet}")

        try:
            # Suppress scapy warnings
            conf.verb = 0

            # Create ARP request
            arp_request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target_subnet)

            # Send and receive
            answered, _ = scapy_srp(
                arp_request, iface=self.interface, timeout=self.timeout, verbose=False
            )
        except OSError as e:
            logger.warning(f"ARP scan failed on {self.interface}: {e}")
            return {}

        # Process responses
        for sent, received in answered:
            ip = received.psrc
            mac = normalize_mac(received.hwsrc)

            if is_valid_mac(mac) and ip:
                vendor = lookup_mac_vendor(mac)
                device = DiscoveredDevice(
                    mac_address=mac,
                    ip_addresses=[ip],
                    manufacturer=vendor if vendor != "Unknown" else "",
                    discovered_by=["arp"],
                    discovery_reasons=["arp:reply"],
                    first_seen=datetime.now().isoformat(),
                    last_seen=datetime.now().isoformat(),
                    arp_data={"response_time": datetime.now().isoformat()},
                )
                self.discovered_devices[mac] = device

        logger.debug(f"ARP scan found {len(self.discovered_devices)} hosts")

        return self.discovered_devices
