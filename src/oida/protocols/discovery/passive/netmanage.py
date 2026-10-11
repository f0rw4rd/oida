"""Schneider Electric NetManage passive listener (NetManagePassiveListener).

Usage:
    listener = NetManagePassiveListener(interface="eth0", timeout=30)
    devices = listener.scan()
"""

from datetime import datetime
from typing import Any, Dict, Optional

from oida.protocols.discovery.listener_base import PassiveListenerBase
from oida.utils.ics_logger import get_module_logger
from oida.protocols.discovery.codecs.netmanage import (
    CMD_RESPONSE_PUBLISH,
    HEADER_SIZE,
    NETMANAGE_RECV_PORT,
    NETMANAGE_SEND_PORT,
    NetManageDataBlock,
    NetManageDevice,
    NetManageHeader,
    parse_response_values,
    xor_encode_decode,
)


logger = get_module_logger(__name__)


class NetManagePassiveListener(PassiveListenerBase):
    """Passive NetManage traffic listener using scapy."""

    PROTOCOL_NAME = "netmanage-passive"
    BPF_FILTER = f"udp port {NETMANAGE_SEND_PORT} or udp port {NETMANAGE_RECV_PORT}"

    def __init__(
        self,
        interface: str,
        timeout: int = 30,
        nxc_logger: Optional[Any] = None,
    ):
        super().__init__(interface, timeout, nxc_logger)
        self.netmanage_devices: Dict[str, NetManageDevice] = {}

    def process_packet(self, packet: Any) -> None:
        """Process a captured packet.

        Args:
            packet: Scapy packet
        """
        try:
            # Check for UDP
            if not packet.haslayer("UDP"):
                return

            udp = packet["UDP"]

            # Check ports
            if udp.sport not in (NETMANAGE_SEND_PORT, NETMANAGE_RECV_PORT) and udp.dport not in (
                NETMANAGE_SEND_PORT,
                NETMANAGE_RECV_PORT,
            ):
                return

            # Get IP layer
            if not packet.haslayer("IP"):
                return

            ip = packet["IP"]
            src_ip = ip.src

            # Get payload
            if not packet.haslayer("Raw"):
                return

            raw_data = bytes(packet["Raw"].load)
            if len(raw_data) < HEADER_SIZE:
                return

            # Decode and parse
            decoded = xor_encode_decode(raw_data)
            header = NetManageHeader.from_bytes(decoded)

            if not header:
                return

            # Log the packet type
            logger.debug(f"NetManage {header.command_name} from {src_ip} MAC={header.mac_address}")

            # For responses, extract device info
            if header.command == CMD_RESPONSE_PUBLISH:
                values = []
                if len(decoded) > HEADER_SIZE:
                    data_block = NetManageDataBlock.from_bytes(decoded, HEADER_SIZE)
                    if data_block:
                        values = data_block.get_string_values()

                fields = parse_response_values(values)

                device = NetManageDevice(
                    ip_address=src_ip,
                    mac_address=header.mac_address,
                    device_name=fields.get("device_name", ""),
                    device_type=fields.get("device_type", ""),
                    firmware_version=fields.get("firmware_version", ""),
                    serial_number=fields.get("serial_number", ""),
                    boot_mode=fields.get("boot_mode", ""),
                    ip_mode="DHCP" if fields.get("ip_mode") == "1" else "Static",
                    subnet_mask=fields.get("subnet_mask", ""),
                    gateway=fields.get("gateway", ""),
                    netbios_name=fields.get("netbios_name", ""),
                    protocol_version=header.version,
                    raw_values=values,
                )

                with self._lock:
                    key = src_ip
                    if key in self.netmanage_devices:
                        self.netmanage_devices[key].last_seen = datetime.now()
                    else:
                        self.netmanage_devices[key] = device
                        self.discovered_devices[key] = device.to_discovered_device()

                        if self.nxc_logger:
                            self.nxc_logger.success(
                                f"NetManage: {src_ip} - {device.device_name or device.mac_address}"
                            )

        except Exception as e:
            logger.debug(f"Error processing NetManage packet: {e}")

    def get_raw_devices(self) -> Dict[str, NetManageDevice]:
        """Get raw NetManageDevice objects with full details."""
        return self.netmanage_devices.copy()
