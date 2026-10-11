"""IBM DB2 discovery (DB2Scanner, UDP 523 broadcast)."""

import re
import threading
import time
from datetime import datetime
from typing import Any, Dict, Optional, Set

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import (
    create_udp_socket,
    get_all_broadcast_addresses,
    validate_interface,
    validate_timeout,
    validate_subnet,
)
from oida.utils.rate_limiter import sendto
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
        sock = None
        try:
            sock = create_udp_socket(self.interface, timeout=0.5, broadcast=True)

            broadcast_addrs = get_all_broadcast_addresses(self.interface, self.subnet)
            for i, broadcast_addr in enumerate(broadcast_addrs):
                sendto(sock, self.DISCOVERY_PROBE, (broadcast_addr, self.PORT))
                logger.debug(f"DB2: Sent discovery to {broadcast_addr}:{self.PORT}")
                if i < len(broadcast_addrs) - 1:
                    time.sleep(0.1)

            start_time = time.time()
            seen_ips: Set[str] = set()

            while time.time() - start_time < self.timeout:
                try:
                    data, addr = sock.recvfrom(4096)
                    ip = addr[0]

                    if ip in seen_ips:
                        continue

                    device = self._parse_response(data, ip)
                    if device:
                        seen_ips.add(ip)
                        with self._lock:
                            self.discovered_devices[ip] = device
                            logger.debug(f"DB2: Found instance at {ip}")

                except TimeoutError:
                    continue
                except OSError as e:
                    logger.debug(f"DB2 socket error: {e}")

            logger.info(f"DB2 found {len(self.discovered_devices)} instances")

        except OSError as e:
            logger.warning(f"DB2 discovery socket error: {e}")
        except Exception as e:
            logger.warning(f"DB2 discovery failed: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except OSError as e:
                    logger.debug(f"sock.close(): {e}")

        return self.discovered_devices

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
