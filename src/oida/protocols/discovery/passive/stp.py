"""Spanning Tree Protocol BPDU listener (STPPassiveListener)."""

import threading
import time
from datetime import datetime
from typing import Dict

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import validate_interface, validate_timeout
from oida.utils.ics_logger import get_module_logger
from oida.utils.lazy_import import lazy_import


_scapy_all = lazy_import("scapy.all", "discovery")

logger = get_module_logger(__name__)


class STPPassiveListener:
    """STP/RSTP switch discovery via BPDU passive listening.

    Usage:
        # Live capture
        listener = STPPassiveListener(interface="eth0", timeout=30)
        devices = listener.scan()

        # Testing - feed packets directly
        listener = STPPassiveListener(interface="eth0")
        listener.feed_packet(mock_bpdu_packet)
    """

    PROTOCOL_NAME = "stp"
    BPF_FILTER = "ether dst 01:80:c2:00:00:00"

    STP_MULTICAST_MAC = "01:80:c2:00:00:00"

    # STP Protocol versions
    PROTOCOL_VERSIONS = {
        0: "STP (802.1D)",
        2: "RSTP (802.1w)",
        3: "MSTP (802.1s)",
    }

    # BPDU Types
    BPDU_TYPES = {
        0x00: "Configuration BPDU",
        0x02: "RST/MST BPDU",
        0x80: "TCN BPDU",
    }

    def __init__(self, interface: str, timeout: int = 30):
        _scapy_all()  # Ensure scapy is available
        self.interface = validate_interface(interface)

        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Run discovery via live capture."""
        return self._live_capture()

    def _live_capture(self) -> Dict[str, DiscoveredDevice]:
        """Passively listen for STP/RSTP BPDUs."""
        if not _scapy_all.is_available:
            logger.warning("scapy not available, STP discovery disabled")
            return self.discovered_devices
        scapy = _scapy_all()
        AsyncSniffer, conf = scapy.AsyncSniffer, scapy.conf

        conf.verb = 0
        logger.debug(f"STP: Listening for BPDUs on {self.interface} for {self.timeout}s")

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
            logger.debug(f"STP: Interface error: {e}")
        except Exception as e:
            logger.debug(f"STP: Sniffer error: {e}")
        finally:
            if sniffer and sniffer.running:
                try:
                    sniffer.stop()
                except OSError as e:
                    logger.debug(f"STP: sniffer stop error: {e}")

        logger.debug(f"STP: Found {len(self.discovered_devices)} switches")
        return self.discovered_devices

    def _safe_process_packet(self, packet) -> None:
        """Wrapper with error handling for packet processing."""
        try:
            if self.should_process_packet(packet):
                self.process_packet(packet)
        except Exception as e:
            logger.debug(f"STP packet error: {e}")

    def should_process_packet(self, packet) -> bool:
        """Check if packet is an STP BPDU."""
        from scapy.all import Ether
        from scapy.layers.l2 import Dot3

        # Check for Ethernet or 802.3 frame
        if Ether in packet:
            dst = packet[Ether].dst.lower()
        elif Dot3 in packet:
            dst = packet[Dot3].dst.lower()
        else:
            return False
        return dst == self.STP_MULTICAST_MAC.lower()

    def process_packet(self, packet) -> None:
        """Process STP BPDU packet."""
        self._parse_bpdu(packet)

    # Testing API
    def feed_packet(self, packet) -> None:
        """Feed single packet for testing."""
        self._safe_process_packet(packet)

    def feed_packets(self, packets) -> Dict[str, DiscoveredDevice]:
        """Feed multiple packets, return results."""
        for pkt in packets:
            self._safe_process_packet(pkt)
        return self.discovered_devices

    def _parse_bpdu(self, packet) -> None:
        """Parse STP/RSTP BPDU frame using Scapy's STP layer fields"""
        try:
            from scapy.all import LLC, STP, Raw

            # Check packet has source MAC
            if not hasattr(packet, "src"):
                return

            # Check for LLC header (DSAP/SSAP = 0x42)
            if not packet.haslayer(LLC):
                return

            llc = packet[LLC]
            if llc.dsap != 0x42 or llc.ssap != 0x42:
                return

            # Prefer Scapy's native STP layer for parsed field access
            if packet.haslayer(STP):
                stp = packet[STP]
            elif packet.haslayer(Raw):
                # Try to dissect raw payload as STP
                try:
                    stp = STP(bytes(packet[Raw].load))
                except Exception as e:
                    logger.debug(f"STP: Raw payload dissection failed: {e}")
                    return
            else:
                return

            # Validate STP protocol ID
            if stp.proto != 0x0000:
                return

            version = stp.version
            bpdu_type = stp.bpdutype

            protocol_name = self.PROTOCOL_VERSIONS.get(version, f"Unknown ({version})")

            # Parse Configuration BPDU (type 0x00 or 0x02)
            if bpdu_type in [0x00, 0x02]:
                flags = stp.bpduflags
                root_priority = stp.rootid
                root_mac = stp.rootmac
                root_path_cost = stp.pathcost
                bridge_priority = stp.bridgeid
                bridge_mac = stp.bridgemac
                port_id = stp.portid

                # Scapy returns timers as float seconds (already divided by 256)
                message_age = stp.age
                max_age = stp.maxage
                hello_time = stp.hellotime
                forward_delay = stp.fwddelay

                # RSTP-specific port role extraction from flags
                is_root = root_mac == bridge_mac
                port_role = None
                if version >= 2:  # RSTP
                    role_bits = (flags >> 2) & 0x03
                    roles = {0: "Unknown", 1: "Alternate/Backup", 2: "Root", 3: "Designated"}
                    port_role = roles.get(role_bits, "Unknown")

                # Use bridge MAC as device identifier
                device_key = bridge_mac

                with self._lock:
                    if device_key not in self.discovered_devices:
                        self.discovered_devices[device_key] = DiscoveredDevice(
                            mac_address=bridge_mac,
                            name=f"Switch ({bridge_mac})",
                            device_type="Network Switch",
                            discovered_by=["stp"],
                            first_seen=datetime.now().isoformat(),
                            last_seen=datetime.now().isoformat(),
                            stp_data={
                                "protocol": protocol_name,
                                "version": version,
                                "bridge_mac": bridge_mac,
                                "bridge_priority": bridge_priority,
                                "root_mac": root_mac,
                                "root_priority": root_priority,
                                "root_path_cost": root_path_cost,
                                "is_root_bridge": is_root,
                                "port_id": port_id,
                                "port_role": port_role,
                                "timers": {
                                    "hello_time": hello_time,
                                    "max_age": max_age,
                                    "forward_delay": forward_delay,
                                    "message_age": message_age,
                                },
                            },
                        )
                        logger.debug(f"STP: Found switch {bridge_mac} ({protocol_name})")
                    else:
                        # Update last seen
                        self.discovered_devices[device_key].last_seen = datetime.now().isoformat()

        except Exception as e:
            logger.debug(f"STP BPDU parse error: {e}")
