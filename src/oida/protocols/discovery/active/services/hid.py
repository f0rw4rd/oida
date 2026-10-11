"""HID Access Control discovery (HIDScanner, UDP 4070 broadcast)."""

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


class HIDScanner:
    """HID Access Control Discovery (UDP 4070).

    HID Global discoveryd service responds to broadcast probes with
    device information including MAC, name, model, firmware version.

    Protocol:
    - Request: ASCII "discover;013;"
    - Response: semicolon-delimited fields (MAC, name, IP, model, version, build_date)

    References:
    - nmap service probe for HID discoveryd
    """

    PORT = 4070
    DISCOVERY_PROBE = b"discover;013;"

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
        """Send HID discovery broadcast and collect responses."""
        sock = None
        try:
            sock = create_udp_socket(self.interface, timeout=0.5, broadcast=True)

            broadcast_addrs = get_all_broadcast_addresses(self.interface, self.subnet)
            for i, broadcast_addr in enumerate(broadcast_addrs):
                sendto(sock, self.DISCOVERY_PROBE, (broadcast_addr, self.PORT))
                logger.debug(f"HID: Sent discovery to {broadcast_addr}:{self.PORT}")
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
                            logger.debug(f"HID: Found device at {ip}")

                except TimeoutError:
                    continue
                except OSError as e:
                    logger.debug(f"HID socket error: {e}")

            logger.info(f"HID found {len(self.discovered_devices)} devices")

        except OSError as e:
            logger.warning(f"HID discovery socket error: {e}")
        except Exception as e:
            logger.warning(f"HID discovery failed: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except OSError as e:
                    logger.debug(f"sock.close(): {e}")

        return self.discovered_devices

    def _parse_response(self, data: bytes, ip: str) -> Optional[DiscoveredDevice]:
        """Parse HID discovery response.

        Response format (confirmed via Metasploit exploit module):
        discovered;length;MAC;name;IP;unknown;model;version;build_date
        - field[0] = "discovered" marker
        - field[1] = total response length (integrity check)
        - field[2] = MAC address
        - field[3] = device name
        - field[4] = IP address
        - field[5] = unknown (typically "1")
        - field[6] = model (e.g. "EH400", "V2-V2000")
        - field[7] = firmware version
        - field[8] = build date
        """
        try:
            text = data.decode("ascii", errors="replace").strip()
        except Exception as e:
            logger.debug(f"HID discovery response ASCII decode failed: {e}")
            return None

        if not text or ";" not in text:
            return None

        fields = text.split(";")

        # Validate response structure
        if len(fields) < 9:
            return None
        if fields[0] != "discovered":
            return None

        hid_data: Dict[str, Any] = {}

        mac = ""
        name = ""
        model = ""
        version = ""

        # Parse fields at correct offsets
        mac = fields[2].strip()
        hid_data["mac_address"] = mac
        name = fields[3].strip()
        hid_data["device_name"] = name
        hid_data["device_ip"] = fields[4].strip()
        model = fields[6].strip()
        hid_data["model"] = model
        version = fields[7].strip()
        hid_data["firmware_version"] = version
        hid_data["build_date"] = fields[8].strip()

        return DiscoveredDevice(
            mac_address=mac,
            ip_addresses=[ip],
            name=name or f"HID Device ({ip})",
            manufacturer="HID Global",
            model=model,
            device_type="Access Control",
            description=f"HID {model} {version}".strip(),
            discovered_by=["hid"],
            first_seen=datetime.now().isoformat(),
            last_seen=datetime.now().isoformat(),
            hid_data=hid_data,
        )
