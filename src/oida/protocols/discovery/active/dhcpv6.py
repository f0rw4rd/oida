"""DHCPv6 discovery scanners.

DHCPv6 uses:
- UDP port 546 (client)
- UDP port 547 (server/relay)
- Multicast ff02::1:2 (all DHCP agents)

DHCPv6 message types:
1: Solicit, 2: Advertise, 3: Request, 4: Confirm, 5: Renew, 6: Rebind,
7: Reply, 8: Release, 9: Decline, 10: Reconfigure, 11: Information-Request,
12: Relay-Forward, 13: Relay-Reply

Useful for discovering:
- IPv6-enabled devices
- DHCPv6 servers
- Device DUIDs (unique identifiers)
- Vendor class information
"""

import threading
import time
from datetime import datetime
from typing import Dict

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import validate_interface, validate_timeout
from oida.utils.rate_limiter import scapy_sendp
from oida.utils.ics_logger import get_module_logger
from oida.utils.lazy_import import lazy_import
from oida.protocols.discovery.codecs.dhcpv6 import (
    DHCPV6_CLIENT_PORT,
    DHCPV6_MULTICAST_ADDR,
    DHCPV6_OPT_DNS_SERVERS,
    DHCPV6_SERVER_PORT,
)


_scapy_all = lazy_import("scapy.all", "discovery")

logger = get_module_logger(__name__)


class DHCPv6ServerScanner:
    """Active DHCPv6 server discovery.

    Sends DHCPv6 Solicit to ff02::1:2 to find all DHCPv6 servers.
    """

    def __init__(self, interface: str, timeout: float = 5.0):
        self.interface = validate_interface(interface)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Send DHCPv6 Solicit and collect Advertise responses."""
        if not _scapy_all.is_available:
            logger.debug("DHCPv6 server scan: scapy not available")
            return {}
        scapy = _scapy_all()
        AsyncSniffer, IPv6, UDP = scapy.AsyncSniffer, scapy.IPv6, scapy.UDP
        Ether, conf, get_if_hwaddr = scapy.Ether, scapy.conf, scapy.get_if_hwaddr

        conf.verb = 0
        logger.debug(f"DHCPv6: Scanning for servers on {self.interface} (timeout: {self.timeout}s)")

        responses = []

        def handle_response(packet):
            try:
                if IPv6 in packet and UDP in packet:
                    if packet[UDP].sport == DHCPV6_SERVER_PORT:
                        responses.append(packet)
            except Exception as e:
                logger.debug(f"DHCPv6 response error: {e}")

        # Start listener
        sniffer = AsyncSniffer(
            iface=self.interface,
            filter=f"udp src port {DHCPV6_SERVER_PORT}",
            prn=handle_response,
            store=False,
        )
        sniffer.start()

        # Build and send DHCPv6 Solicit using Scapy layers
        try:
            solicit_layer = self._build_solicit()
            src_mac = get_if_hwaddr(self.interface)

            # IPv6 multicast MAC for ff02::1:2: 33:33:00:01:00:02
            pkt = (
                Ether(src=src_mac, dst="33:33:00:01:00:02")
                / IPv6(dst=DHCPV6_MULTICAST_ADDR, hlim=64)
                / UDP(sport=DHCPV6_CLIENT_PORT, dport=DHCPV6_SERVER_PORT)
                / solicit_layer
            )

            scapy_sendp(pkt, iface=self.interface, verbose=False)
            logger.debug("DHCPv6: Sent Solicit to ff02::1:2")

        except Exception as e:
            logger.debug(f"DHCPv6 Solicit send error: {e}")

        # Wait for responses
        time.sleep(self.timeout)
        sniffer.stop()

        # Process responses
        for pkt in responses:
            try:
                src_ip = pkt[IPv6].src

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
                            device_type="DHCPv6 Server",
                            discovered_by=["dhcpv6-scan"],
                            first_seen=datetime.now().isoformat(),
                            last_seen=datetime.now().isoformat(),
                        )
                        device.dhcpv6_data = {
                            "is_server": True,
                            "protocol": "DHCPv6/UDP",
                            "port": DHCPV6_SERVER_PORT,
                        }
                        self.discovered_devices[device_key] = device
                        logger.debug(f"DHCPv6 server: {src_ip}")

            except Exception as e:
                logger.debug(f"DHCPv6 response parse error: {e}")

        logger.debug(f"DHCPv6: {len(self.discovered_devices)} servers found")
        return self.discovered_devices

    def _build_solicit(self):
        """Build DHCPv6 Solicit message using Scapy layers.

        Returns a Scapy packet layer containing:
        - DHCP6_Solicit with random transaction ID
        - Client ID option with DUID-LLT (link-layer + time)
        - Elapsed Time option (0)
        - Option Request for DNS servers
        """
        import os
        import time
        from scapy.layers.dhcp6 import (
            DHCP6_Solicit,
            DHCP6OptClientId,
            DHCP6OptElapsedTime,
            DHCP6OptOptReq,
            DUID_LLT,
        )

        # Random transaction ID (3 bytes)
        trid = int.from_bytes(os.urandom(3), "big")

        # DUID-LLT: Link-layer address + time
        base_time = 946684800  # 2000-01-01 00:00:00 UTC
        time_since = int(time.time() - base_time)
        # Random MAC for DUID (as colon-separated hex string)
        random_mac = ":".join(f"{b:02x}" for b in os.urandom(6))

        duid = DUID_LLT(type=1, hwtype=1, timeval=time_since, lladdr=random_mac)

        return (
            DHCP6_Solicit(trid=trid)
            / DHCP6OptClientId(duid=duid)
            / DHCP6OptElapsedTime(elapsedtime=0)
            / DHCP6OptOptReq(reqopts=[DHCPV6_OPT_DNS_SERVERS])
        )
