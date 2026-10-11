"""Dahua DHIP "DHDiscover.search" discovery
(DahuaDHDiscoverScanner, UDP 37810, multicast 239.255.255.251).

References:
- Dahua DHIP framing + DHDiscover.search probe:
  - https://github.com/mcw0/DahuaConsole/blob/master/net.py
  - response deviceInfo fields (client.notifyDevInfo):
    https://github.com/bozzzzo/dahua-tools/blob/master/Dahua-JSON-Debug-Console-v2.py
"""

import json
import struct
import threading
import time
from datetime import datetime
from typing import Any, Dict, Optional

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import create_udp_socket, validate_interface, validate_timeout
from oida.utils.rate_limiter import sendto
from oida.utils.ics_logger import get_module_logger


logger = get_module_logger(__name__)


class DahuaDHDiscoverScanner:
    """Dahua DHDiscover camera/NVR discovery (UDP 37810, mcast 239.255.255.251).

    Dahua devices answer a multicast ``DHDiscover.search`` request with a
    ``client.notifyDevInfo`` reply carrying model, serial, firmware, IP and
    MAC. Both the request and reply are DHIP-framed: a 32-byte binary header
    (magic ``20 00 00 00 'DHIP'`` + session/id/length fields) followed by a
    JSON body.

    Protocol (per mcw0/DahuaConsole net.py):
    - Probe payload: {"method":"DHDiscover.search","params":{"mac":"","uni":1}}
    - DHIP header: p64_be(0x2000000044484950) + 8 zero bytes
        + p32_le(len) + 4 zero + p32_le(len) + 4 zero
    - Response: 32-byte DHIP header + JSON
        {"mac": "...", "method": "client.notifyDevInfo",
         "params": {"deviceInfo": {"DeviceType","SerialNo","Version",
                    "IPv4Address": {"IPAddress","DefaultGateway","SubnetMask",
                                    "DhcpEnable"}, ...}}}

    OT-safety: read-only. NOTE: UDP 37810 is a documented reflection/
    amplification vector - single multicast probe, no resend, no source spoof.
    """

    MULTICAST_ADDR = "239.255.255.251"
    PORT = 37810

    # DHIP magic: 0x2000000044484950 big-endian == b"\x20\x00\x00\x00DHIP"
    _DHIP_MAGIC = struct.pack(">Q", 0x2000000044484950)
    _PROBE_JSON = b'{"method":"DHDiscover.search","params":{"mac":"","uni":1}}'

    def __init__(self, interface: str, timeout: int = 10):
        self.interface = validate_interface(interface)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()

    def _build_probe(self) -> bytes:
        """Build the DHIP-framed DHDiscover.search probe."""
        body = self._PROBE_JSON
        n = len(body)
        header = (
            self._DHIP_MAGIC
            + b"\x00" * 8
            + struct.pack("<I", n)
            + b"\x00" * 4
            + struct.pack("<I", n)
            + b"\x00" * 4
        )
        return header + body

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Send the DHDiscover multicast probe and collect replies."""
        sock = None
        try:
            sock = create_udp_socket(
                self.interface,
                timeout=2.0,
                multicast_ttl=2,
                bind_port=self.PORT,
                reuse_addr=True,
            )

            sendto(sock, self._build_probe(), (self.MULTICAST_ADDR, self.PORT))
            logger.debug(f"Dahua: sent DHDiscover to {self.MULTICAST_ADDR}:{self.PORT}")

            start_time = time.time()
            while time.time() - start_time < self.timeout:
                try:
                    data, addr = sock.recvfrom(65535)
                    device = self._parse_response(data, addr[0])
                    if device:
                        with self._lock:
                            key = device.ip_addresses[0] if device.ip_addresses else addr[0]
                            self.discovered_devices[key] = device
                            logger.debug(f"Dahua: found {key}")
                except TimeoutError:
                    pass  # single probe, no resend (OT safety)
                except OSError as e:
                    logger.debug(f"Dahua recv error: {e}")

            logger.info(f"Dahua found {len(self.discovered_devices)} devices")

        except OSError as e:
            logger.warning(f"Dahua socket error: {e}")
        except Exception as e:
            logger.warning(f"Dahua discovery failed: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except OSError as e:
                    logger.debug(f"sock.close(): {e}")

        return self.discovered_devices

    def _parse_response(self, data: bytes, ip: str) -> Optional[DiscoveredDevice]:
        """Parse a DHIP DHDiscover reply into a DiscoveredDevice.

        Tolerates both DHIP-framed replies (strip the 32-byte header) and
        bare JSON by locating the first ``{`` and decoding to the trailing
        NUL/whitespace. Returns None for anything that is not a DHDiscover
        device-info reply.
        """
        if not data:
            return None

        # Locate the JSON body whether or not a DHIP header is present.
        brace = data.find(b"{")
        if brace == -1:
            return None
        try:
            payload = data[brace:].rstrip(b"\x00").strip()
            obj = json.loads(payload.decode("latin-1"))
        except (ValueError, UnicodeDecodeError) as e:
            logger.debug(f"Dahua JSON parse failed: {e}")
            return None

        if not isinstance(obj, dict):
            return None

        params = obj.get("params")
        device_info = params.get("deviceInfo") if isinstance(params, dict) else None
        if not isinstance(device_info, dict):
            return None

        # Flatten the nested IPv4Address block for convenience while keeping
        # the full deviceInfo verbatim.
        ipv4 = device_info.get("IPv4Address")
        ipv4 = ipv4 if isinstance(ipv4, dict) else {}
        reported_ip = str(ipv4.get("IPAddress", "")).strip()

        mac = str(obj.get("mac", "") or device_info.get("mac", "")).strip()
        model = str(device_info.get("DeviceType", "")).strip()
        serial = str(device_info.get("SerialNo", "")).strip()
        version = str(device_info.get("Version", "")).strip()

        dahua_data: Dict[str, Any] = {
            "DeviceType": model,
            "SerialNo": serial,
            "Version": version,
            "mac": mac,
            "IPAddress": reported_ip,
            "DefaultGateway": str(ipv4.get("DefaultGateway", "")).strip(),
            "SubnetMask": str(ipv4.get("SubnetMask", "")).strip(),
            "DhcpEnable": ipv4.get("DhcpEnable"),
            "Vendor": str(device_info.get("Vendor", "")).strip(),
            "deviceInfo": device_info,
        }
        # Drop empty scalar fields for a tidy payload (keep deviceInfo).
        dahua_data = {
            k: v for k, v in dahua_data.items() if v not in ("", None) or k == "deviceInfo"
        }

        ip_addresses = [reported_ip] if reported_ip else ([ip] if ip else [])
        description = f"Dahua {model} {version}".strip()

        return DiscoveredDevice(
            mac_address=mac,
            ip_addresses=ip_addresses,
            name=model or f"Dahua Device ({ip})",
            manufacturer="Dahua",
            model=model,
            device_type="Camera",
            description=description,
            discovered_by=["dahua"],
            discovery_reasons=["dahua:DHDiscover"],
            first_seen=datetime.now().isoformat(),
            last_seen=datetime.now().isoformat(),
            dahua_data=dahua_data,
        )
