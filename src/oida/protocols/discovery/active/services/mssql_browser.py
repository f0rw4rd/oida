"""MS-SQL Browser Service discovery (MSSQLBrowserScanner, UDP 1434 broadcast)."""

import threading
import time
from datetime import datetime
from typing import Dict, Optional, Set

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


class MSSQLBrowserScanner:
    """MS-SQL Browser Service Discovery (UDP 1434).

    SQL Server Browser Service responds to broadcast probes with
    instance information including name, version, and TCP port.

    Protocol:
    - Request: single byte 0x02 (CLNT_BCAST_EX)
    - Response: semicolon-delimited key-value pairs

    References:
    - nmap ms-sql-info script
    - MS-SQLR protocol specification
    """

    PORT = 1434
    DISCOVERY_PROBE = b"\x02"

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
        """Send MS-SQL Browser discovery broadcast and collect responses."""
        sock = None
        try:
            sock = create_udp_socket(self.interface, timeout=0.5, broadcast=True)

            broadcast_addrs = get_all_broadcast_addresses(self.interface, self.subnet)
            for i, broadcast_addr in enumerate(broadcast_addrs):
                sendto(sock, self.DISCOVERY_PROBE, (broadcast_addr, self.PORT))
                logger.debug(f"MSSQL: Sent discovery to {broadcast_addr}:{self.PORT}")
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
                            logger.debug(f"MSSQL: Found instance at {ip}")

                except TimeoutError:
                    continue
                except OSError as e:
                    logger.debug(f"MSSQL socket error: {e}")

            logger.info(f"MSSQL found {len(self.discovered_devices)} instances")

        except OSError as e:
            logger.warning(f"MSSQL discovery socket error: {e}")
        except Exception as e:
            logger.warning(f"MSSQL discovery failed: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except OSError as e:
                    logger.debug(f"sock.close(): {e}")

        return self.discovered_devices

    def _parse_response(self, data: bytes, ip: str) -> Optional[DiscoveredDevice]:
        """Parse MS-SQL Browser response.

        Response starts with 0x05 header byte, then semicolon-delimited
        key-value pairs. Multiple instances separated by ;; (confirmed via
        Metasploit mssql_ping mixin).

        Format: ServerName;SRV;InstanceName;INST;Version;X.Y;tcp;1433;;ServerName;...
        """
        if len(data) < 3:
            return None

        # Skip header bytes (0x05 + 2-byte length)
        try:
            text = data[3:].decode("ascii", errors="replace").rstrip("\x00")
        except Exception as e:
            logger.debug(f"MSSQL SSRP response ASCII decode failed: {e}")
            return None

        if not text:
            return None

        # Split on ;; to handle multiple instances per host
        instance_texts = [s.strip(";") for s in text.split(";;") if s.strip(";")]
        if not instance_texts:
            return None

        instances = []
        for inst_text in instance_texts:
            parts = inst_text.split(";")
            kv = {}
            for j in range(0, len(parts) - 1, 2):
                key = parts[j].strip()
                val = parts[j + 1].strip()
                if key:
                    kv[key] = val
            if kv:
                instances.append(kv)

        if not instances:
            return None

        # Use first instance for primary device fields
        primary = instances[0]

        mssql_data = {
            "instances": instances,
            "instance_count": len(instances),
            "server_name": primary.get("ServerName", ""),
            "instance_name": primary.get("InstanceName", ""),
            "version": primary.get("Version", ""),
            "tcp_port": primary.get("tcp", ""),
            "named_pipe": primary.get("np", ""),
            "is_clustered": primary.get("IsClustered", ""),
        }

        name = primary.get("ServerName", "")
        instance = primary.get("InstanceName", "")
        version = primary.get("Version", "")
        desc = f"SQL Server {version}" if version else "SQL Server"
        if instance:
            desc += f" ({instance})"
        if len(instances) > 1:
            desc += f" +{len(instances) - 1} more"

        return DiscoveredDevice(
            ip_addresses=[ip],
            name=name or f"MSSQL Server ({ip})",
            manufacturer="Microsoft",
            device_type="Database Server",
            description=desc,
            discovered_by=["mssql"],
            first_seen=datetime.now().isoformat(),
            last_seen=datetime.now().isoformat(),
            mssql_data=mssql_data,
        )
