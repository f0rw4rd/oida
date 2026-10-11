"""Sybase ASA discovery (SybaseScanner, UDP 2638 broadcast)."""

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


class SybaseScanner:
    """Sybase ASA Discovery (UDP 2638).

    Sybase Adaptive Server Anywhere responds to TDS connectionless
    ping packets with instance name and port.

    Protocol:
    - Request: TDS CONNECTIONLESS_TDS ping (~62 bytes)
    - Response: binary with instance name and port

    References:
    - nmap sybase-info script
    - TDS protocol specification
    """

    PORT = 2638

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

    def _build_probe(self) -> bytes:
        """Build TDS connectionless ping packet.

        TDS header: type(1)=0x04 (response) + status(1)=0x01 (EOM) +
        length(2) + channel(2) + packet_number(1) + window(1)
        Then TDS_PRELOGIN with version option.
        """
        # Minimal TDS 5.0 connectionless ping (SERVERINFO request)
        # This is the format used by nmap's sybase probe
        header = b"\x1a"  # TDS_MGMT type
        # DB-Library SERVERINFO request
        payload = b"\x00" * 15  # Padding
        payload += b"\x02"  # Command: SERVERINFO
        payload += b"\x00" * 44  # Remaining padding

        return header + payload

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Send Sybase discovery broadcast and collect responses."""
        sock = None
        try:
            sock = create_udp_socket(self.interface, timeout=0.5, broadcast=True)

            probe = self._build_probe()
            broadcast_addrs = get_all_broadcast_addresses(self.interface, self.subnet)
            for i, broadcast_addr in enumerate(broadcast_addrs):
                sendto(sock, probe, (broadcast_addr, self.PORT))
                logger.debug(f"Sybase: Sent discovery to {broadcast_addr}:{self.PORT}")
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
                            logger.debug(f"Sybase: Found instance at {ip}")

                except TimeoutError:
                    continue
                except OSError as e:
                    logger.debug(f"Sybase socket error: {e}")

            logger.info(f"Sybase found {len(self.discovered_devices)} instances")

        except OSError as e:
            logger.warning(f"Sybase discovery socket error: {e}")
        except Exception as e:
            logger.warning(f"Sybase discovery failed: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except OSError as e:
                    logger.debug(f"sock.close(): {e}")

        return self.discovered_devices

    def _parse_response(self, data: bytes, ip: str) -> Optional[DiscoveredDevice]:
        """Parse Sybase discovery response.

        Response contains instance name and port in binary format.
        """
        if len(data) < 2:
            return None

        sybase_data: Dict[str, Any] = {}

        # Try to extract readable strings for instance name
        try:
            text = data.decode("ascii", errors="replace")
            # Look for server name pattern
            readable = re.findall(r"[\x20-\x7e]{3,}", text)
            if readable:
                sybase_data["server_info"] = readable
                if len(readable) > 0:
                    sybase_data["instance_name"] = readable[0]
        except Exception as e:
            logger.debug(f"Sybase discovery response ASCII decode failed: {e}")

        instance = sybase_data.get("instance_name", "")
        desc = f"Sybase ASA ({instance})" if instance else "Sybase ASA"

        return DiscoveredDevice(
            ip_addresses=[ip],
            name=instance or f"Sybase Server ({ip})",
            manufacturer="SAP/Sybase",
            device_type="Database Server",
            description=desc,
            discovered_by=["sybase"],
            first_seen=datetime.now().isoformat(),
            last_seen=datetime.now().isoformat(),
            sybase_data=sybase_data,
        )
