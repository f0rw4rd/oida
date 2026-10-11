"""EtherNet/IP device discovery (EtherNetIPScanner, ListIdentity broadcast)."""

import threading
from datetime import datetime
from typing import Dict, Optional

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import (
    get_interface_ip,
    validate_interface,
    validate_subnet,
    validate_timeout,
)
from oida.utils.ics_logger import get_module_logger
from oida.utils.lazy_import import lazy_import


_ethernetip = lazy_import("oida.protocols.ethernetip", "EtherNet/IP")

logger = get_module_logger(__name__)


class EtherNetIPScanner:
    """EtherNet/IP device discovery via List Identity broadcast.

    Uses the standalone broadcast_discovery function from the ethernetip module.
    """

    def __init__(
        self,
        interface: str,
        subnet: Optional[str] = None,
        timeout: int = 10,
    ):
        self.interface = validate_interface(interface)
        self.subnet = validate_subnet(subnet)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Send List Identity broadcast and collect responses."""
        if not _ethernetip.is_available:
            logger.warning("EtherNet/IP: ethernetip module not available")
            return self.discovered_devices
        try:
            broadcast_discovery = _ethernetip().broadcast_discovery

            # Get local IP for the interface
            lhost = get_interface_ip(self.interface)
            if not lhost:
                logger.debug(f"EtherNet/IP: Could not get IP for {self.interface}")
                return self.discovered_devices

            logger.debug(f"EtherNet/IP: Broadcasting from {lhost} (subnet: {self.subnet})")

            # Call the standalone broadcast function
            devices = broadcast_discovery(
                lhost=lhost,
                subnet=self.subnet,
                timeout=float(self.timeout),
            )

            # Convert results to DiscoveredDevice objects
            for dev in devices:
                ip = dev.get("ip_address", "")
                if not ip:
                    continue

                revision = dev.get("revision", (0, 0))
                if isinstance(revision, tuple):
                    revision_str = f"{revision[0]}.{revision[1]}"
                else:
                    revision_str = str(revision)

                device_info = DiscoveredDevice(
                    ip_addresses=[ip],
                    name=dev.get("product_name") or f"EtherNet/IP Device ({ip})",
                    manufacturer=dev.get("vendor_name", "Unknown"),
                    model=f"Product Code {dev.get('product_code', 0)}",
                    device_type=dev.get("device_type_name", "EtherNet/IP Device"),
                    discovered_by=["ethernetip"],
                    first_seen=datetime.now().isoformat(),
                    last_seen=datetime.now().isoformat(),
                    ethernetip_data={
                        "vendor_id": dev.get("vendor_id", 0),
                        "vendor_name": dev.get("vendor_name", "Unknown"),
                        "device_type": dev.get("device_type", 0),
                        "device_type_name": dev.get("device_type_name", "Unknown"),
                        "product_code": dev.get("product_code", 0),
                        "revision": revision_str,
                        "serial_number": dev.get("serial_number", 0),
                        "product_name": dev.get("product_name", ""),
                        "status": dev.get("status", 0),
                        "state": dev.get("state", 0),
                        "state_name": dev.get("state_name", "Unknown"),
                    },
                )

                with self._lock:
                    self.discovered_devices[ip] = device_info
                    logger.debug(
                        f"EtherNet/IP: Found {ip} - {device_info.manufacturer} {device_info.name}"
                    )

        except Exception as e:
            logger.warning(f"EtherNet/IP discovery failed: {e}")

        return self.discovered_devices
