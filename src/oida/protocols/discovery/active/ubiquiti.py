"""Ubiquiti device discovery (UbiquitiScanner, UDP 10001, broadcast).

References:
- Ubiquiti probe + TLV codes (nmap ubiquiti-discovery.nse):
  https://nmap.org/nsedoc/scripts/ubiquiti-discovery.html
  https://github.com/nmap/nmap/blob/master/scripts/ubiquiti-discovery.nse
"""

import struct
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


class UbiquitiScanner:
    """Ubiquiti device discovery (UDP 10001, broadcast).

    Sends the v1 and v2 discovery probes; Ubiquiti devices reply with a
    TLV-encoded record carrying MAC, IP, hostname, model, firmware and ESSID.

    Protocol (per nmap ubiquiti-discovery.nse):
    - Probe v1: 01 00 00 00   ; v2: 02 08 00 00
        (version, command, 2-byte length = 0)
    - Response: byte0 version, byte1 command, bytes2-3 length (BE), then TLV
        records: type(1) + length(2 BE) + value. Key TLV types:
        0x01 MAC(6), 0x02 MAC(6)+IP(4), 0x03 firmware, 0x0a uptime(4 BE),
        0x0b hostname, 0x0c model(short), 0x0d ESSID, 0x14 model(v1),
        0x15 model(v2), 0x16 version.

    OT-safety: caution - active probe and a known reflection vector; we send a
    single probe per broadcast address and never spoof the source.
    """

    PORT = 10001
    PROBE_V1 = b"\x01\x00\x00\x00"
    PROBE_V2 = b"\x02\x08\x00\x00"

    # TLV type -> (key, kind). kind: "str", "mac", "ip", "mac_ip", "u32".
    _TLV = {
        0x01: ("mac", "mac"),
        0x02: ("mac_ip", "mac_ip"),
        0x03: ("firmware", "str"),
        0x0A: ("uptime", "u32"),
        0x0B: ("hostname", "str"),
        0x0C: ("model_short", "str"),
        0x0D: ("essid", "str"),
        0x14: ("model", "str"),
        0x15: ("model", "str"),
        0x16: ("version", "str"),
    }

    def __init__(self, interface: str, subnet: Optional[str] = None, timeout: int = 10):
        self.interface = validate_interface(interface)
        self.subnet = validate_subnet(subnet)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()

    def scan(self) -> Dict[str, DiscoveredDevice]:
        sock = None
        try:
            sock = create_udp_socket(self.interface, timeout=0.5, broadcast=True)
            for addr in get_all_broadcast_addresses(self.interface, self.subnet):
                sendto(sock, self.PROBE_V1, (addr, self.PORT))
                sendto(sock, self.PROBE_V2, (addr, self.PORT))
                logger.debug(f"Ubiquiti: sent probes to {addr}:{self.PORT}")

            start_time = time.time()
            while time.time() - start_time < self.timeout:
                try:
                    data, addr = sock.recvfrom(4096)
                    device = self._parse_response(data, addr[0])
                    if device:
                        with self._lock:
                            key = device.ip_addresses[0] if device.ip_addresses else addr[0]
                            self.discovered_devices[key] = device
                            logger.debug(f"Ubiquiti: found {key}")
                except TimeoutError:
                    continue
                except OSError as e:
                    logger.debug(f"Ubiquiti socket error: {e}")

            logger.info(f"Ubiquiti found {len(self.discovered_devices)} devices")
        except OSError as e:
            logger.warning(f"Ubiquiti discovery socket error: {e}")
        except Exception as e:
            logger.warning(f"Ubiquiti discovery failed: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except OSError as e:
                    logger.debug(f"sock.close(): {e}")
        return self.discovered_devices

    @staticmethod
    def _mac(b: bytes) -> str:
        return ":".join(f"{x:02x}" for x in b[:6])

    def _parse_response(self, data: bytes, ip: str) -> Optional[DiscoveredDevice]:
        """Parse a Ubiquiti discovery reply (TLV-encoded)."""
        # version (0x01/0x02) + command + 2-byte BE payload length.
        if len(data) < 4 or data[0] not in (0x01, 0x02):
            return None
        payload_len = struct.unpack_from(">H", data, 2)[0]
        body = data[4 : 4 + payload_len]
        if not body:
            return None

        fields: Dict[str, Any] = {}
        mac = ""
        reported_ip = ""
        pos = 0
        while pos + 3 <= len(body):
            ttype = body[pos]
            tlen = struct.unpack_from(">H", body, pos + 1)[0]
            value = body[pos + 3 : pos + 3 + tlen]
            if len(value) < tlen:
                break  # truncated TLV
            pos += 3 + tlen

            entry = self._TLV.get(ttype)
            if not entry:
                continue
            key, kind = entry
            if kind == "str":
                fields[key] = value.split(b"\x00", 1)[0].decode("utf-8", "replace").strip()
            elif kind == "mac" and len(value) >= 6:
                mac = self._mac(value)
                fields["mac"] = mac
            elif kind == "mac_ip" and len(value) >= 10:
                mac = self._mac(value[:6])
                reported_ip = ".".join(str(x) for x in value[6:10])
                fields["mac"] = mac
                fields["ip"] = reported_ip
            elif kind == "u32" and len(value) >= 4:
                fields[key] = struct.unpack(">I", value[:4])[0]

        if not fields:
            return None

        model = fields.get("model") or fields.get("model_short", "")
        ip_addresses = [reported_ip] if reported_ip else ([ip] if ip else [])
        return DiscoveredDevice(
            mac_address=mac,
            ip_addresses=ip_addresses,
            name=fields.get("hostname") or model or f"Ubiquiti Device ({ip})",
            manufacturer="Ubiquiti",
            model=model,
            device_type="Network Equipment",
            description=f"Ubiquiti {model}".strip(),
            discovered_by=["ubiquiti"],
            discovery_reasons=["ubiquiti:discovery"],
            first_seen=datetime.now().isoformat(),
            last_seen=datetime.now().isoformat(),
            ubiquiti_data=fields,
        )
