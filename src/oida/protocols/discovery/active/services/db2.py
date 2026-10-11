"""IBM DB2 discovery (DB2Scanner, UDP 523 broadcast)."""

import re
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


class DB2Scanner:
    """IBM DB2 Discovery Service (UDP 523).

    DB2 instances respond to DB2GETADDR broadcast probes with
    server name and version information.

    Protocol:
    - Request: "DB2GETADDR\x00SQL09010\x00"
    - Response: "DB2RETADDR" followed by version and server info

    References:
    - nmap db2-discover script
    - IBM DB2 Administration Server
    """

    PORT = 523
    DISCOVERY_PROBE = b"DB2GETADDR\x00SQL09010\x00"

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
        """Send DB2 discovery broadcast and collect responses."""
        return broadcast_probe_scan(
            self,
            label="DB2",
            port=self.PORT,
            create_socket=create_udp_socket,
            broadcast_addresses=get_all_broadcast_addresses,
            noun="instance",
        )

    def _parse_response(self, data: bytes, ip: str) -> Optional[DiscoveredDevice]:
        """Parse DB2 discovery response.

        Response contains "DB2RETADDR" marker followed by version and server info.
        """
        try:
            text = data.decode("ascii", errors="replace")
        except Exception as e:
            logger.debug(f"DB2 discovery response ASCII decode failed: {e}")
            return None

        if "DB2RETADDR" not in text:
            return None

        db2_data: Dict[str, Any] = {}

        # Extract version (SQLxxxxx pattern)
        version_match = re.search(r"SQL\d+", text)
        if version_match:
            db2_data["version"] = version_match.group(0)

        # Extract server name (typically after null bytes)
        parts = text.split("\x00")
        server_name = ""
        for part in parts:
            part = part.strip()
            if part and part != "DB2RETADDR" and not part.startswith("SQL"):
                server_name = part
                break
        if server_name:
            db2_data["server_name"] = server_name

        version = db2_data.get("version", "")
        desc = f"IBM DB2 {version}" if version else "IBM DB2"

        return DiscoveredDevice(
            ip_addresses=[ip],
            name=server_name or f"DB2 Server ({ip})",
            manufacturer="IBM",
            device_type="Database Server",
            description=desc,
            discovered_by=["db2"],
            first_seen=datetime.now().isoformat(),
            last_seen=datetime.now().isoformat(),
            db2_data=db2_data,
        )
