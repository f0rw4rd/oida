"""Active IGMP membership query (IGMPQueryScanner).

Sends an IGMP general query so multicast members on the link report the
groups they joined.
"""

import threading
import time
from datetime import datetime
from typing import Dict

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import validate_interface, validate_timeout
from oida.shared.igmp_constants import IGMP_PROTOCOL
from oida.utils.rate_limiter import scapy_sendp
from oida.utils.ics_logger import get_module_logger
from oida.utils.lazy_import import lazy_import


_scapy_all = lazy_import("scapy.all", "discovery")

logger = get_module_logger(__name__)


class IGMPQueryScanner:
    """Active IGMP query scanner.

    Sends IGMP General Membership Query to discover all multicast-enabled
    devices on the network. Devices will respond with membership reports.

    Note: This requires raw socket access and may trigger network security alerts.
    """

    def __init__(self, interface: str, timeout: float = 5.0):
        self.interface = validate_interface(interface)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Send IGMP query and collect membership reports."""
        if not _scapy_all.is_available:
            logger.debug("IGMP query: scapy not available")
            return {}
        scapy = _scapy_all()
        AsyncSniffer, IP, conf = scapy.AsyncSniffer, scapy.IP, scapy.conf
        Ether, get_if_hwaddr = scapy.Ether, scapy.get_if_hwaddr

        conf.verb = 0
        logger.debug(f"IGMP query: Scanning on {self.interface} (timeout: {self.timeout}s)")

        responses = []

        def handle_response(packet):
            try:
                if IP in packet and packet[IP].proto == IGMP_PROTOCOL:
                    responses.append(packet)
            except Exception as e:
                logger.debug(f"IGMP response error: {e}")

        # Start listener
        sniffer = AsyncSniffer(
            iface=self.interface,
            filter="igmp",
            prn=handle_response,
            store=False,
        )
        sniffer.start()

        # Build and send IGMPv2 General Membership Query
        # Destination: 224.0.0.1 (all hosts)
        try:
            from scapy.contrib.igmp import IGMP

            src_mac = get_if_hwaddr(self.interface)

            # IGMP multicast MAC for 224.0.0.1: 01:00:5e:00:00:01
            pkt = (
                Ether(src=src_mac, dst="01:00:5e:00:00:01")
                / IP(dst="224.0.0.1", proto=IGMP_PROTOCOL, ttl=1)
                / IGMP(type=0x11, mrcode=100, gaddr="0.0.0.0")
            )

            scapy_sendp(pkt, iface=self.interface, verbose=False)
            logger.debug("IGMP query: Sent general membership query")

        except Exception as e:
            logger.debug(f"IGMP query send error: {e}")

        # Wait for responses
        time.sleep(self.timeout)
        sniffer.stop()

        # Process responses
        for pkt in responses:
            try:
                from scapy.all import Ether

                src_ip = pkt[IP].src

                # Extract MAC from Ethernet layer if available
                src_mac = ""
                if Ether in pkt:
                    src_mac = pkt[Ether].src

                # Use MAC as key if available, otherwise fall back to IP
                device_key = src_mac if src_mac else f"ip:{src_ip}"

                with self._lock:
                    if device_key not in self.discovered_devices:
                        device = DiscoveredDevice(
                            mac_address=src_mac,
                            ip_addresses=[src_ip],
                            device_type="",
                            discovered_by=["igmp-query"],
                            first_seen=datetime.now().isoformat(),
                            last_seen=datetime.now().isoformat(),
                        )
                        device.igmp_data = {
                            "protocol": "IGMP",
                            "discovered_via": "query",
                        }
                        self.discovered_devices[device_key] = device
                        logger.debug(f"IGMP query: {src_ip} responded")

            except Exception as e:
                logger.debug(f"IGMP response parse error: {e}")

        logger.debug(f"IGMP query: {len(self.discovered_devices)} devices responded")
        return self.discovered_devices
