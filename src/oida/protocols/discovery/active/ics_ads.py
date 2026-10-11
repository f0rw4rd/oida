"""Beckhoff ADS/TwinCAT device discovery (ADSScanner)."""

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
    validate_subnet,
    validate_timeout,
)
from oida.utils.rate_limiter import sendto
from oida.utils.ics_logger import get_module_logger


logger = get_module_logger(__name__)


class ADSScanner:
    """Beckhoff ADS/TwinCAT device discovery via UDP broadcast.

    Uses UDP port 48899 with Beckhoff discovery protocol:
    - Magic: 0x71146603 (little-endian)
    - Service 1: Identify (query device info)
    - TLV response format for device details
    """

    ADS_UDP_PORT = 48899
    ADS_UDP_MAGIC = 0x71146603  # Beckhoff UDP protocol signature (LE: 03 66 14 71)
    ADS_UDP_SVC_IDENTIFY = 1  # Query remote system info

    # TLV tag types from ADS protocol
    ADS_UDP_TAG = {
        "STATUS": 1,
        "PASSWORD": 2,
        "TC_VERSION": 3,
        "OS_VERSION": 4,
        "HOSTNAME": 5,
        "NETID": 7,
        "OPTIONS": 9,
        "ROUTE_NAME": 12,
        "USERNAME": 13,
        "FINGERPRINT": 18,
    }

    def __init__(
        self,
        interface: str,
        subnet: Optional[str] = None,
        timeout: int = 10,
    ):
        self.interface = validate_interface(interface)
        self.subnet = validate_subnet(subnet)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Send ADS UDP discovery broadcast and collect responses."""
        try:
            sock = create_udp_socket(self.interface, timeout=2.0, broadcast=True)

            # Build discovery request (Identify service)
            # Format: magic(4) + invoke_id(4) + operation(4) + reserved(16) = 28 bytes
            invoke_id = 0x00000001
            operation = self.ADS_UDP_SVC_IDENTIFY
            request = struct.pack("<III", self.ADS_UDP_MAGIC, invoke_id, operation) + b"\x00" * 16

            # Send to all broadcast addresses to reach devices on different subnets
            broadcast_addrs = get_all_broadcast_addresses(self.interface, self.subnet)
            for i, broadcast_addr in enumerate(broadcast_addrs):
                sendto(sock, request, (broadcast_addr, self.ADS_UDP_PORT))
                logger.debug(f"ADS: Sent discovery to {broadcast_addr}:{self.ADS_UDP_PORT}")
                # Small delay between broadcasts
                if i < len(broadcast_addrs) - 1:
                    time.sleep(0.1)

            # Collect responses
            start_time = time.time()
            seen_ips: Set[str] = set()

            while time.time() - start_time < self.timeout:
                try:
                    data, addr = sock.recvfrom(1024)
                    ip = addr[0]

                    if ip in seen_ips:
                        continue

                    device_info = self._parse_discovery_response(data, ip)
                    if device_info:
                        seen_ips.add(ip)
                        with self._lock:
                            self.discovered_devices[ip] = device_info
                            logger.debug(f"ADS: Found {ip} - {device_info.name}")

                except TimeoutError:
                    continue
                except Exception as e:
                    logger.debug(f"ADS receive error: {e}")

            sock.close()
            logger.info(f"ADS found {len(self.discovered_devices)} devices")

        except Exception as e:
            logger.warning(f"ADS discovery failed: {e}")

        return self.discovered_devices

    def _parse_discovery_response(self, data: bytes, ip: str) -> Optional[DiscoveredDevice]:
        """Parse ADS UDP discovery response."""
        try:
            if len(data) < 12:
                return None

            # Validate magic
            magic, resp_invoke, resp_op = struct.unpack("<III", data[:12])
            if magic != self.ADS_UDP_MAGIC:
                return None

            # Parse TLV data after 12-byte header
            device_data = self._parse_tlv_tags(data[12:])

            hostname = device_data.get("hostname", "")
            netid = device_data.get("netid", "")
            tc_version = device_data.get("tc_version", "")
            os_version = device_data.get("os_version", "")

            ads_data = {
                "hostname": hostname,
                "netid": netid,
                "tc_version": tc_version,
                "os_version": os_version,
                "fingerprint": device_data.get("fingerprint", ""),
            }

            return DiscoveredDevice(
                ip_addresses=[ip],
                name=hostname or f"TwinCAT Device ({ip})",
                manufacturer="Beckhoff",
                model="TwinCAT",
                device_type="Beckhoff ADS/TwinCAT",
                description=f"TwinCAT {tc_version}" if tc_version else "TwinCAT PLC",
                discovered_by=["ads"],
                first_seen=datetime.now().isoformat(),
                last_seen=datetime.now().isoformat(),
                ads_data=ads_data,
            )

        except Exception as e:
            logger.debug(f"ADS parse error for {ip}: {e}")
            return None

    def _parse_tlv_tags(self, data: bytes) -> Dict[str, Any]:
        """Parse TLV tags from ADS UDP discovery response."""
        result: Dict[str, Any] = {}
        pos = 0

        while pos + 4 <= len(data):
            try:
                tag_type, tag_len = struct.unpack("<HH", data[pos : pos + 4])
                pos += 4

                if tag_len == 0 or pos + tag_len > len(data):
                    break

                tag_data = data[pos : pos + tag_len]
                pos += tag_len

                if tag_type == self.ADS_UDP_TAG["HOSTNAME"]:
                    result["hostname"] = tag_data.rstrip(b"\x00").decode("utf-8", errors="ignore")
                elif tag_type == self.ADS_UDP_TAG["NETID"]:
                    if len(tag_data) >= 6:
                        result["netid"] = ".".join(str(b) for b in tag_data[:6])
                elif tag_type == self.ADS_UDP_TAG["TC_VERSION"]:
                    if len(tag_data) >= 4:
                        result["tc_version"] = (
                            f"{tag_data[0]}.{tag_data[1]}.{struct.unpack('<H', tag_data[2:4])[0]}"
                        )
                elif tag_type == self.ADS_UDP_TAG["OS_VERSION"]:
                    result["os_version"] = tag_data.rstrip(b"\x00").decode("utf-8", errors="ignore")
                elif tag_type == self.ADS_UDP_TAG["FINGERPRINT"]:
                    result["fingerprint"] = tag_data.hex()

            except Exception:
                break

        return result
