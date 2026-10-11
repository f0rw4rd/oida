"""SonicWall firewall discovery (SonicWallScanner, UDP 26214 broadcast)."""

import socket
import threading
from datetime import datetime
from typing import Any, Dict, Optional

from oida.protocols.discovery.active.broadcast_scan import broadcast_probe_scan
from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import (
    create_udp_socket,
    get_all_broadcast_addresses,
    validate_interface,
    validate_timeout,
    validate_subnet,
)
from oida.utils.ics_logger import get_module_logger


logger = get_module_logger(__name__)


class SonicWallScanner:
    """SonicWall Firewall Discovery (UDP 26214).

    SonicWall appliances respond to "ackfin ping" broadcast probes
    with device information at fixed binary offsets.

    Protocol:
    - Request: "ackfin ping\x00"
    - Response: binary structure with IP@40, netmask@44, serial@48, firmware@54

    References:
    - nmap sonicwall-discover script
    """

    PORT = 26214
    DISCOVERY_PROBE = b"ackfin ping\x00"

    def __init__(
        self,
        interface: str,
        subnet: Optional[str] = None,
        timeout: float = 5.0,
    ):
        self.interface = validate_interface(interface)
        self.subnet = validate_subnet(subnet)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Send SonicWall discovery broadcast and collect responses."""
        return broadcast_probe_scan(
            self,
            label="SonicWall",
            port=self.PORT,
            create_socket=create_udp_socket,
            broadcast_addresses=get_all_broadcast_addresses,
        )

    def _parse_response(self, data: bytes, ip: str) -> Optional[DiscoveredDevice]:
        """Parse SonicWall discovery response.

        Binary response with fixed offsets:
        - Bytes 40-43: Device IP address
        - Bytes 44-47: Subnet mask
        - Bytes 48-53: Serial number (6 bytes)
        - Bytes 54+: Firmware version (null-terminated string)
        """
        if len(data) < 54:
            return None

        sonicwall_data: Dict[str, Any] = {}

        # Extract device IP
        try:
            device_ip = socket.inet_ntoa(data[40:44])
            sonicwall_data["device_ip"] = device_ip
        except Exception:
            device_ip = ""

        # Extract subnet mask
        try:
            netmask = socket.inet_ntoa(data[44:48])
            sonicwall_data["netmask"] = netmask
        except Exception as e:
            logger.debug(f"SonicWall: netmask inet_ntoa failed: {e}")

        # Extract serial number
        serial = data[48:54].hex()
        sonicwall_data["serial"] = serial

        # Extract firmware version
        firmware = ""
        if len(data) > 54:
            try:
                end = data.index(b"\x00", 54) if b"\x00" in data[54:] else len(data)
                firmware = data[54:end].decode("ascii", errors="replace").strip()
                sonicwall_data["firmware"] = firmware
            except Exception as e:
                logger.debug(f"SonicWall firmware string parse failed: {e}")

        desc = f"SonicWall (serial: {serial})"
        if firmware:
            desc += f" fw:{firmware}"

        return DiscoveredDevice(
            ip_addresses=[ip],
            name=f"SonicWall ({ip})",
            manufacturer="SonicWall",
            device_type="Firewall",
            description=desc,
            discovered_by=["sonicwall"],
            first_seen=datetime.now().isoformat(),
            last_seen=datetime.now().isoformat(),
            sonicwall_data=sonicwall_data,
        )
