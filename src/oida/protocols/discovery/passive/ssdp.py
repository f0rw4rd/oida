"""Passive SSDP traffic listener (SSDPPassiveListener, scapy-based)."""

from datetime import datetime
from typing import Dict, Optional

from oida.protocols.discovery.listener_base import PassiveListenerBase
from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import SSDP_PORT
from oida.utils.ics_logger import get_module_logger


logger = get_module_logger(__name__)


class SSDPPassiveListener(PassiveListenerBase):
    """Passive SSDP traffic listener using scapy.

    Captures SSDP multicast traffic (NOTIFY announcements and M-SEARCH responses)
    without sending any packets.

    SSDP uses:
    - Multicast 239.255.255.250:1900
    - UDP protocol

    Supports:
    - Live capture via AsyncSniffer
    - Direct packet feeding for testing
    """

    PROTOCOL_NAME = "ssdp-passive"
    BPF_FILTER = f"udp port {SSDP_PORT}"

    def should_process_packet(self, packet) -> bool:
        """Check if packet is an SSDP packet."""
        from scapy.all import UDP, IP

        if UDP not in packet or IP not in packet:
            return False
        return packet[UDP].sport == SSDP_PORT or packet[UDP].dport == SSDP_PORT

    def process_packet(self, packet) -> None:
        """Process captured SSDP packet."""
        try:
            from scapy.all import IP, Raw, Ether

            src_ip = packet[IP].src
            dst_ip = packet[IP].dst

            # Extract MAC from Ethernet layer if available
            src_mac = ""
            if Ether in packet:
                src_mac = packet[Ether].src

            if Raw not in packet:
                return

            payload = bytes(packet[Raw].load).decode("utf-8", errors="ignore")

            # Parse SSDP message
            ssdp_info = self._parse_ssdp(payload)
            if not ssdp_info:
                return

            msg_type = ssdp_info.get("type", "unknown")

            with self._lock:
                # Use MAC as key if available, otherwise fall back to IP
                device_key = src_mac if src_mac else f"ssdp:{src_ip}"

                is_new = device_key not in self.discovered_devices
                if is_new:
                    device = DiscoveredDevice(
                        mac_address=src_mac,
                        ip_addresses=[src_ip],
                        name=ssdp_info.get("friendly_name", ""),
                        manufacturer="",
                        model="",
                        device_type=ssdp_info.get("device_type", ""),
                        discovered_by=["ssdp-passive"],
                        first_seen=datetime.now().isoformat(),
                        last_seen=datetime.now().isoformat(),
                    )
                    self.discovered_devices[device_key] = device
                else:
                    device = self.discovered_devices[device_key]
                    device.last_seen = datetime.now().isoformat()

                # Refresh on every packet, not just the first: a later NOTIFY can
                # carry a changed LOCATION/USN, and an ssdp:byebye must be
                # reflected rather than leaving a stale "alive" record forever.
                # Prefer newly-seen non-empty values but keep prior ones when
                # this packet omits a field.
                existing = getattr(device, "ssdp_data", None) or {}

                def _prefer(key: str, new_val):
                    return new_val if new_val else existing.get(key)

                device.ssdp_data = {
                    "msg_type": msg_type,
                    "location": _prefer("location", ssdp_info.get("location")),
                    "server": _prefer("server", ssdp_info.get("server")),
                    "usn": _prefer("usn", ssdp_info.get("usn")),
                    "nt": _prefer("nt", ssdp_info.get("nt")),
                    "nts": _prefer("nts", ssdp_info.get("nts")),
                    "st": _prefer("st", ssdp_info.get("st")),
                    "cache_control": _prefer("cache_control", ssdp_info.get("cache-control")),
                    "multicast_dst": _prefer("multicast_dst", dst_ip),
                    "protocol": "SSDP/UDP",
                }

                if is_new:
                    nt = ssdp_info.get("nt", ssdp_info.get("st", "?"))
                    logger.debug(f"SSDP: {src_ip} {msg_type} {nt}")

        except Exception as e:
            logger.debug(f"SSDP parse error: {e}")

    def _parse_ssdp(self, payload: str) -> Optional[Dict]:
        """Parse SSDP message (NOTIFY or M-SEARCH response)."""
        try:
            lines = payload.split("\r\n")
            result = {}

            # Determine message type from first line
            first_line = lines[0].upper()
            if first_line.startswith("NOTIFY"):
                result["type"] = "NOTIFY"
            elif first_line.startswith("HTTP/1.1 200"):
                result["type"] = "RESPONSE"
            elif first_line.startswith("M-SEARCH"):
                result["type"] = "M-SEARCH"
            else:
                return None

            # Parse headers
            for line in lines[1:]:
                if ":" in line:
                    key, value = line.split(":", 1)
                    result[key.strip().lower()] = value.strip()

            return result

        except Exception as e:
            logger.debug(f"SSDP parse failed: {e}")
            return None
