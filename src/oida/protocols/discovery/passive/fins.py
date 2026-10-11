"""FINS/Omron passive listener (FINSPassiveListener).

FINS (Factory Interface Network Service) is Omron's protocol for PLC communication.
Omron devices respond to UDP broadcasts on port 9600.
"""

from datetime import datetime

from oida.protocols.discovery.listener_base import PassiveListenerBase
from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import is_valid_discovered_ip, is_valid_mac
from oida.utils.ics_logger import get_module_logger
from oida.protocols.discovery.codecs.fins import FINS_UDP_PORT


logger = get_module_logger(__name__)


class FINSPassiveListener(PassiveListenerBase):
    """Passive FINS traffic listener.

    Listens for FINS UDP traffic to discover Omron devices without sending probes.

    Usage:
        # Live capture
        listener = FINSPassiveListener(interface="eth0", timeout=30)
        devices = listener.scan()

        # Testing - feed packets directly
        listener = FINSPassiveListener(interface="eth0")
        listener.feed_packet(mock_fins_packet)
    """

    PROTOCOL_NAME = "fins-passive"
    BPF_FILTER = f"udp port {FINS_UDP_PORT}"

    def should_process_packet(self, packet) -> bool:
        """Check if packet is a FINS packet."""
        from scapy.all import UDP, IP

        if UDP not in packet or IP not in packet:
            return False
        return packet[UDP].dport == FINS_UDP_PORT or packet[UDP].sport == FINS_UDP_PORT

    def process_packet(self, packet) -> None:
        """Process captured FINS packet."""
        from scapy.all import IP, Ether

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        # Extract MAC from Ethernet layer if available
        src_mac = ""
        dst_mac = ""
        if Ether in packet:
            src_mac = packet[Ether].src
            dst_mac = packet[Ether].dst

        # Record both source and destination if they're using FINS
        for ip_addr, mac_addr in [(src_ip, src_mac), (dst_ip, dst_mac)]:
            # Use central validation (excludes local IPs, broadcast, etc.)
            if not is_valid_discovered_ip(ip_addr, self.interface):
                continue

            # Filter out broadcast/multicast MACs
            if not is_valid_mac(mac_addr):
                continue

            with self._lock:
                # Use MAC as key if available, otherwise fall back to IP
                device_key = mac_addr if mac_addr else f"ip:{ip_addr}"
                if device_key not in self.discovered_devices:
                    device = DiscoveredDevice(
                        mac_address=mac_addr,
                        ip_addresses=[ip_addr],
                        manufacturer="Omron",
                        device_type="PLC",
                        discovered_by=["fins-passive"],
                        first_seen=datetime.now().isoformat(),
                        last_seen=datetime.now().isoformat(),
                    )
                    device.fins_data = {
                        "protocol": "FINS/UDP",
                        "port": FINS_UDP_PORT,
                        "passive": True,
                    }
                    self.discovered_devices[device_key] = device
                    logger.debug(f"FINS passive: {ip_addr}")
                else:
                    self.discovered_devices[device_key].last_seen = datetime.now().isoformat()
