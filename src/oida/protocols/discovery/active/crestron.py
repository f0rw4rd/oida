"""Crestron CIP AutoDiscovery (CrestronCIPScanner, UDP 41794, broadcast).

References:
- Crestron probe/response offsets + regexes (working tool):
  https://github.com/StephenGenusa/Crestron-List-Devices-On-Network/blob/master/List_Crestron_Devices.py
  https://github.com/Phenomite/AMP-Research/blob/master/Port%2041794%20-%20Crestron%20CIP/README.md
"""

import re
import threading
import time
from datetime import datetime
from typing import Any, Dict, Optional

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import (
    create_udp_socket,
    get_all_broadcast_addresses,
    validate_interface,
    validate_subnet,
    validate_timeout,
)
from oida.utils.rate_limiter import sendto
from oida.utils.ics_logger import get_module_logger


logger = get_module_logger(__name__)


class CrestronCIPScanner:
    """Crestron CIP AutoDiscovery (UDP 41794, broadcast).

    Mirrors the Crestron Toolbox "Device Discovery" broadcast: a single packet
    whose control byte is ``0x14`` makes Crestron control processors reply with
    a fixed-size record (control byte ``0x15``) carrying hostname and firmware
    (the firmware string embeds the model).

    Protocol (per StephenGenusa working tool + AMP-Research):
    - Probe (broadcast 255.255.255.255:41794), 266 bytes:
        14 00 00 00 01 04 00 03 00 00  "feed" (66 65 65 64)  + 252 x 00
    - Response: control byte 0x15, ~394 bytes. Hostname is parsed from
        data[9:40] via /\\x00([a-zA-Z0-9-]{2,30})\\x00/ and the firmware/version
        from data[265:350] via /\\x00([\\w].{10,80})\\x00/.

    OT-safety: read-only, unauthenticated by design.
    """

    PORT = 41794
    PROBE = (
        b"\x14\x00\x00\x00\x01\x04\x00\x03\x00\x00" + b"feed" + b"\x00" * 252
    )  # 266 bytes, verbatim from StephenGenusa List_Crestron_Devices.py
    RESPONSE_CONTROL_BYTE = 0x15

    _HOSTNAME_RE = re.compile(rb"\x00([a-zA-Z0-9-]{2,30})\x00")
    _FIRMWARE_RE = re.compile(rb"\x00([\w][\x20-\x7e]{10,80})\x00")

    def __init__(self, interface: str, subnet: Optional[str] = None, timeout: int = 10):
        self.interface = validate_interface(interface)
        self.subnet = validate_subnet(subnet)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()

    def _build_probe(self) -> bytes:
        return self.PROBE

    def scan(self) -> Dict[str, DiscoveredDevice]:
        sock = None
        try:
            sock = create_udp_socket(self.interface, timeout=2.0, broadcast=True)
            for addr in get_all_broadcast_addresses(self.interface, self.subnet):
                sendto(sock, self._build_probe(), (addr, self.PORT))
                logger.debug(f"Crestron: sent probe to {addr}:{self.PORT}")

            start_time = time.time()
            while time.time() - start_time < self.timeout:
                try:
                    data, addr = sock.recvfrom(65535)
                    device = self._parse_response(data, addr[0])
                    if device:
                        with self._lock:
                            self.discovered_devices[addr[0]] = device
                            logger.debug(f"Crestron: found {addr[0]}")
                except TimeoutError:
                    pass
                except OSError as e:
                    logger.debug(f"Crestron recv error: {e}")

            logger.info(f"Crestron found {len(self.discovered_devices)} devices")
        except OSError as e:
            logger.warning(f"Crestron socket error: {e}")
        except Exception as e:
            logger.warning(f"Crestron discovery failed: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except OSError as e:
                    logger.debug(f"sock.close(): {e}")
        return self.discovered_devices

    def _parse_response(self, data: bytes, ip: str) -> Optional[DiscoveredDevice]:
        """Parse a Crestron CIP discovery reply (control byte 0x15)."""
        # Need the control byte and enough length to reach the firmware slice.
        if len(data) < 41 or data[0] != self.RESPONSE_CONTROL_BYTE:
            return None

        host_match = self._HOSTNAME_RE.search(data[9:40])
        fw_match = self._FIRMWARE_RE.search(data[265:350]) if len(data) >= 267 else None
        if not host_match and not fw_match:
            return None

        hostname = host_match.group(1).decode("ascii", "replace") if host_match else ""
        firmware = fw_match.group(1).decode("ascii", "replace") if fw_match else ""
        # The firmware string embeds the model, e.g. "DIN-AP3 [v1.503...]".
        model = firmware.split(" [")[0].strip() if firmware else ""

        crestron_data: Dict[str, Any] = {
            "hostname": hostname,
            "firmware": firmware,
            "model": model,
        }
        crestron_data = {k: v for k, v in crestron_data.items() if v}

        return DiscoveredDevice(
            ip_addresses=[ip] if ip else [],
            name=hostname or f"Crestron Device ({ip})",
            manufacturer="Crestron",
            model=model,
            device_type="AV Control System",
            description=f"Crestron {model} {firmware}".strip(),
            discovered_by=["crestron"],
            discovery_reasons=["crestron:cip"],
            first_seen=datetime.now().isoformat(),
            last_seen=datetime.now().isoformat(),
            crestron_data=crestron_data,
        )
