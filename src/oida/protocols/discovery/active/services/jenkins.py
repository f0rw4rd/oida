"""Jenkins CI auto-discovery (JenkinsScanner, UDP 33848 broadcast)."""

import os
import re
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


class JenkinsScanner:
    """Jenkins CI Auto-Discovery (UDP 33848).

    Jenkins instances respond to any UDP packet on port 33848
    with an XML response containing version, server URL, and slave port.

    Protocol:
    - Request: any bytes (10 random bytes used)
    - Response: XML <hudson> document with version, url, server-id, slave-port

    References:
    - nmap jenkins-discover script
    - Jenkins auto-discovery protocol
    """

    PORT = 33848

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
        """Send Jenkins discovery broadcast and collect responses."""
        sock = None
        try:
            sock = create_udp_socket(self.interface, timeout=0.5, broadcast=True)

            # Jenkins responds to any UDP data; use random bytes
            probe = os.urandom(10)
            broadcast_addrs = get_all_broadcast_addresses(self.interface, self.subnet)
            for i, broadcast_addr in enumerate(broadcast_addrs):
                sendto(sock, probe, (broadcast_addr, self.PORT))
                logger.debug(f"Jenkins: Sent discovery to {broadcast_addr}:{self.PORT}")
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
                            logger.debug(f"Jenkins: Found instance at {ip}")

                except TimeoutError:
                    continue
                except OSError as e:
                    logger.debug(f"Jenkins socket error: {e}")

            logger.info(f"Jenkins found {len(self.discovered_devices)} instances")

        except OSError as e:
            logger.warning(f"Jenkins discovery socket error: {e}")
        except Exception as e:
            logger.warning(f"Jenkins discovery failed: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except OSError as e:
                    logger.debug(f"sock.close(): {e}")

        return self.discovered_devices

    def _parse_response(self, data: bytes, ip: str) -> Optional[DiscoveredDevice]:
        """Parse Jenkins discovery response.

        Response is XML: <hudson><version>...</version><url>...</url>
        <server-id>...</server-id><slave-port>...</slave-port></hudson>
        """
        try:
            text = data.decode("utf-8", errors="replace")
        except Exception as e:
            logger.debug(f"Jenkins discovery response UTF-8 decode failed: {e}")
            return None

        if "<hudson>" not in text and "<jenkins>" not in text:
            return None

        jenkins_data: Dict[str, str] = {}

        # Parse XML fields with regex (avoid xml.etree for robustness)
        version_match = re.search(r"<version>([^<]+)</version>", text)
        url_match = re.search(r"<url>([^<]+)</url>", text)
        server_id_match = re.search(r"<server-id>([^<]+)</server-id>", text)
        slave_port_match = re.search(r"<slave-port>([^<]+)</slave-port>", text)

        if version_match:
            jenkins_data["version"] = version_match.group(1)
        if url_match:
            jenkins_data["url"] = url_match.group(1)
        if server_id_match:
            jenkins_data["server_id"] = server_id_match.group(1)
        if slave_port_match:
            jenkins_data["slave_port"] = slave_port_match.group(1)

        version = jenkins_data.get("version", "")
        desc = f"Jenkins {version}" if version else "Jenkins CI"

        return DiscoveredDevice(
            ip_addresses=[ip],
            name=f"Jenkins ({ip})",
            manufacturer="Jenkins/CloudBees",
            device_type="CI/CD Server",
            description=desc,
            discovered_by=["jenkins"],
            first_seen=datetime.now().isoformat(),
            last_seen=datetime.now().isoformat(),
            jenkins_data=jenkins_data,
        )
