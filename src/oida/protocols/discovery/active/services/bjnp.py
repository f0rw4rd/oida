"""Canon BJNP printer discovery (BJNPScanner, UDP 8611/8612 broadcast)."""

import socket
import struct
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


class BJNPScanner:
    """Canon BJNP Printer Discovery (UDP 8611/8612).

    Canon printers and MFPs respond to BJNP broadcast probes.
    Port 8611 is for printing, 8612 for scanning.

    Protocol:
    - Request: 16-byte BJNP header (magic "BJNP" + type + code=1 + seq + session + length)
    - Response: BJNP header + payload; follow-up identity query for MFG/MDL/DES/VER

    References:
    - nmap bjnp-discover script
    - CUPS BJNP backend
    """

    PORTS = [8611, 8612]
    BJNP_MAGIC = b"BJNP"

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

    def _build_probe(self, dev_type: int = 1) -> bytes:
        """Build BJNP discovery probe packet.

        Header: BJNP(4) + type(1) + code(1) + seq(2) + session(2) + length(4) + padding(2)
        """
        # fields: type 1=print 2=scan, code 1=discover, seq/session 0, length 0
        return struct.pack(">4sBBHHI2x", self.BJNP_MAGIC, dev_type, 0x01, 0, 0, 0)

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Send BJNP discovery broadcast and collect responses."""
        sock = None
        try:
            sock = create_udp_socket(self.interface, timeout=0.5, broadcast=True)

            broadcast_addrs = get_all_broadcast_addresses(self.interface, self.subnet)
            for port in self.PORTS:
                dev_type = 1 if port == 8611 else 2
                probe = self._build_probe(dev_type)
                for i, broadcast_addr in enumerate(broadcast_addrs):
                    sendto(sock, probe, (broadcast_addr, port))
                    logger.debug(f"BJNP: Sent discovery to {broadcast_addr}:{port}")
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
                            logger.debug(f"BJNP: Found printer at {ip}")

                except TimeoutError:
                    continue
                except OSError as e:
                    logger.debug(f"BJNP socket error: {e}")

            # Try identity query on discovered devices for model details
            for ip, device in list(self.discovered_devices.items()):
                self._query_identity(ip, device)

            logger.info(f"BJNP found {len(self.discovered_devices)} printers")

        except OSError as e:
            logger.warning(f"BJNP discovery socket error: {e}")
        except Exception as e:
            logger.warning(f"BJNP discovery failed: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except OSError as e:
                    logger.debug(f"sock.close(): {e}")

        return self.discovered_devices

    def _parse_response(self, data: bytes, ip: str) -> Optional[DiscoveredDevice]:
        """Parse BJNP discovery response."""
        if len(data) < 16:
            return None

        # Verify BJNP magic
        if data[:4] != self.BJNP_MAGIC:
            return None

        bjnp_data = {
            "type": data[4],
            "code": data[5],
        }

        # Extract payload if present (length field is at offset 10 in BJNP header)
        payload_len = struct.unpack(">I", data[10:14])[0] if len(data) >= 14 else 0
        if payload_len > 0 and len(data) >= 16 + payload_len:
            bjnp_data["payload"] = data[16 : 16 + payload_len].hex()

        return DiscoveredDevice(
            ip_addresses=[ip],
            name=f"Canon Printer ({ip})",
            manufacturer="Canon",
            device_type="Printer",
            description="Canon BJNP printer/MFP",
            discovered_by=["bjnp"],
            first_seen=datetime.now().isoformat(),
            last_seen=datetime.now().isoformat(),
            bjnp_data=bjnp_data,
        )

    def _query_identity(self, ip: str, device: DiscoveredDevice) -> None:
        """Send BJNP identity query to get MFG/MDL/DES/VER."""
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(2.0)
            # Identity query: type=1, code=0x30 (GET_ID)
            probe = struct.pack(">4sBBHHI2x", self.BJNP_MAGIC, 1, 0x30, 1, 0, 0)
            sendto(sock, probe, (ip, 8611))
            data, _ = sock.recvfrom(4096)

            if len(data) > 16:
                payload = data[16:]
                try:
                    # IEEE 1284 device ID string
                    id_str = payload.decode("ascii", errors="replace")
                    bjnp_data = device.bjnp_data or {}

                    # Parse key-value pairs (KEY:VALUE;)
                    for field in id_str.split(";"):
                        if ":" in field:
                            key, _, val = field.partition(":")
                            key = key.strip().upper()
                            val = val.strip()
                            if key == "MFG" or key == "MANUFACTURER":
                                device.manufacturer = val
                            elif key == "MDL" or key == "MODEL":
                                device.model = val
                                device.name = val
                            elif key == "DES" or key == "DESCRIPTION":
                                device.description = val
                            elif key == "VER":
                                bjnp_data["version"] = val

                    bjnp_data["device_id"] = id_str
                    device.bjnp_data = bjnp_data
                except Exception as e:
                    logger.debug(f"BJNP: device_id parse/store failed: {e}")
        except OSError as e:
            logger.debug(f"BJNP identity query failed: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except OSError as e:
                    logger.debug(f"sock.close(): {e}")
