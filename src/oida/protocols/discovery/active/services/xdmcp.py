"""XDMCP display manager discovery (XDMCPScanner, UDP 177 broadcast)."""

import struct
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


class XDMCPScanner:
    """XDMCP Display Manager Discovery (UDP 177).

    X Display Manager Control Protocol responds to BROADCAST_QUERY
    with WILLING messages containing hostname and status.

    Protocol:
    - Request: 6 bytes - version(2)=1 + opcode(2)=3 (BROADCAST_QUERY) + length(2)=1 + auth_name_len(1)=0
    - Response: WILLING - version(2) + opcode(2)=5 + length(2) + auth + hostname + status

    References:
    - nmap xdmcp-discover script
    - RFC 1148 (XDMCP)
    """

    PORT = 177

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
        """Build XDMCP BROADCAST_QUERY packet.

        version=1, opcode=3 (BroadcastQuery), length=1, auth_count=0
        """
        return struct.pack(">HHH", 1, 3, 1) + b"\x00"

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Send XDMCP broadcast query and collect responses."""
        sock = None
        try:
            sock = create_udp_socket(self.interface, timeout=0.5, broadcast=True)

            probe = self._build_probe()
            broadcast_addrs = get_all_broadcast_addresses(self.interface, self.subnet)
            for i, broadcast_addr in enumerate(broadcast_addrs):
                sendto(sock, probe, (broadcast_addr, self.PORT))
                logger.debug(f"XDMCP: Sent broadcast query to {broadcast_addr}:{self.PORT}")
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
                            logger.debug(f"XDMCP: Found display manager at {ip}")

                except TimeoutError:
                    continue
                except OSError as e:
                    logger.debug(f"XDMCP socket error: {e}")

            logger.info(f"XDMCP found {len(self.discovered_devices)} display managers")

        except OSError as e:
            logger.warning(f"XDMCP discovery socket error: {e}")
        except Exception as e:
            logger.warning(f"XDMCP discovery failed: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except OSError as e:
                    logger.debug(f"sock.close(): {e}")

        return self.discovered_devices

    def _parse_response(self, data: bytes, ip: str) -> Optional[DiscoveredDevice]:
        """Parse XDMCP WILLING response.

        Format: version(2) + opcode(2) + length(2) + auth_name_len(2) + auth_name +
                hostname_len(2) + hostname + status_len(2) + status
        """
        if len(data) < 6:
            return None

        version, opcode, _ = struct.unpack(">HHH", data[:6])

        # Opcode 5 = WILLING
        if opcode != 5:
            return None

        xdmcp_data: Dict[str, Any] = {"version": version}

        offset = 6
        hostname = ""
        status = ""

        try:
            # Skip authentication name
            if offset + 2 <= len(data):
                auth_len = struct.unpack(">H", data[offset : offset + 2])[0]
                offset += 2 + auth_len

            # Read hostname
            if offset + 2 <= len(data):
                host_len = struct.unpack(">H", data[offset : offset + 2])[0]
                offset += 2
                if offset + host_len <= len(data):
                    hostname = data[offset : offset + host_len].decode("ascii", errors="replace")
                    xdmcp_data["hostname"] = hostname
                    offset += host_len

            # Read status
            if offset + 2 <= len(data):
                status_len = struct.unpack(">H", data[offset : offset + 2])[0]
                offset += 2
                if offset + status_len <= len(data):
                    status = data[offset : offset + status_len].decode("ascii", errors="replace")
                    xdmcp_data["status"] = status
        except Exception as e:
            logger.debug(f"XDMCP field parse failed: {e}")

        desc = f"XDMCP ({hostname})" if hostname else "XDMCP Display Manager"
        if status:
            desc += f" - {status}"

        return DiscoveredDevice(
            ip_addresses=[ip],
            name=hostname or f"XDMCP Host ({ip})",
            device_type="Display Manager",
            description=desc,
            discovered_by=["xdmcp"],
            first_seen=datetime.now().isoformat(),
            last_seen=datetime.now().isoformat(),
            xdmcp_data=xdmcp_data,
        )
