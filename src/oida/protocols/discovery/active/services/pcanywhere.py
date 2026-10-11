"""Symantec pcAnywhere discovery (PCAnywhereScanner, UDP 5632 broadcast)."""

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


class PCAnywhereScanner:
    """Symantec pcAnywhere Discovery (UDP 5632).

    pcAnywhere hosts respond to "NQ" (Name Query) and "ST" (Status)
    broadcast probes.

    Protocol (confirmed via Metasploit auxiliary/scanner/pcanywhere/pcanywhere_udp):
    - NQ probe: "NQ" (2 bytes) -> NR response with 24-byte name + 8-byte capabilities
    - ST probe: "ST" (2 bytes) -> ST response with availability status at byte[4]

    Status byte values:
    - 0x43 (67) = Available
    - 0x0B (11) = Busy

    References:
    - Metasploit: auxiliary/scanner/pcanywhere/pcanywhere_udp
    - pcAnywhere protocol documentation
    """

    PORT = 5632
    NQ_PROBE = b"NQ"
    ST_PROBE = b"ST"
    DISCOVERY_PROBE = b"NQ"  # Primary probe for compatibility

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
        """Send pcAnywhere NQ + ST discovery broadcasts and collect responses."""
        sock = None
        try:
            sock = create_udp_socket(self.interface, timeout=0.5, broadcast=True)

            broadcast_addrs = get_all_broadcast_addresses(self.interface, self.subnet)
            # Send both NQ and ST probes (like Metasploit)
            for probe in [self.NQ_PROBE, self.ST_PROBE]:
                for i, broadcast_addr in enumerate(broadcast_addrs):
                    sendto(sock, probe, (broadcast_addr, self.PORT))
                    logger.debug(
                        f"pcAnywhere: Sent {probe.decode()} to {broadcast_addr}:{self.PORT}"
                    )
                    if i < len(broadcast_addrs) - 1:
                        time.sleep(0.1)

            start_time = time.time()
            seen_ips: Set[str] = set()

            while time.time() - start_time < self.timeout:
                try:
                    data, addr = sock.recvfrom(4096)
                    ip = addr[0]

                    # Parse NR or ST responses
                    if data[:2] == b"NR" and ip not in seen_ips:
                        device = self._parse_nr_response(data, ip)
                        if device:
                            seen_ips.add(ip)
                            with self._lock:
                                self.discovered_devices[ip] = device
                                logger.debug(f"pcAnywhere: Found host at {ip}")
                    elif data[:2] == b"ST" and ip in self.discovered_devices:
                        self._parse_st_response(data, ip)

                except TimeoutError:
                    continue
                except OSError as e:
                    logger.debug(f"pcAnywhere socket error: {e}")

            logger.info(f"pcAnywhere found {len(self.discovered_devices)} hosts")

        except OSError as e:
            logger.warning(f"pcAnywhere discovery socket error: {e}")
        except Exception as e:
            logger.warning(f"pcAnywhere discovery failed: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except OSError as e:
                    logger.debug(f"sock.close(): {e}")

        return self.discovered_devices

    def _parse_nr_response(self, data: bytes, ip: str) -> Optional[DiscoveredDevice]:
        """Parse pcAnywhere NR (Name Response).

        Metasploit format: NR + 24-byte name field + 8-byte capabilities field.
        Name is padded with underscores/nulls.
        """
        if len(data) < 3:
            return None
        if data[:2] != b"NR":
            return None

        pcanywhere_data: Dict[str, str] = {}

        name_data = data[2:]
        server_name = ""
        capabilities = ""

        # Metasploit uses fixed-width fields: 24-byte name + 8-byte capabilities
        if len(name_data) >= 24:
            raw_name = name_data[:24]
            server_name = (
                raw_name.replace(b"_", b" ")
                .rstrip(b"\x00 ")
                .decode("ascii", errors="replace")
                .strip()
            )
            # Filter to printable chars
            server_name = "".join(c for c in server_name if 32 <= ord(c) < 127).strip()

            if len(name_data) >= 32:
                raw_caps = name_data[24:32]
                capabilities = (
                    raw_caps.replace(b"_", b" ")
                    .rstrip(b"\x00 ")
                    .decode("ascii", errors="replace")
                    .strip()
                )
                capabilities = "".join(c for c in capabilities if 32 <= ord(c) < 127).strip()
        else:
            # Short response, best-effort extraction
            try:
                clean = name_data.rstrip(b"\x00").decode("ascii", errors="replace")
                server_name = "".join(c for c in clean if 32 <= ord(c) < 127).strip()
            except Exception as e:
                logger.debug(f"pcAnywhere: server-name decode failed: {e}")

        if server_name:
            pcanywhere_data["server_name"] = server_name
        if capabilities:
            pcanywhere_data["capabilities"] = capabilities

        desc = f"pcAnywhere ({server_name})" if server_name else "pcAnywhere Host"

        return DiscoveredDevice(
            ip_addresses=[ip],
            name=server_name or f"pcAnywhere ({ip})",
            manufacturer="Symantec",
            device_type="Remote Access",
            description=desc,
            discovered_by=["pcanywhere"],
            first_seen=datetime.now().isoformat(),
            last_seen=datetime.now().isoformat(),
            pcanywhere_data=pcanywhere_data,
        )

    def _parse_st_response(self, data: bytes, ip: str) -> None:
        """Parse pcAnywhere ST (Status) response.

        Metasploit: byte[4] == 0x43 (67) = Available, 0x0B (11) = Busy.
        Updates existing device record with status.
        """
        if len(data) < 5:
            return

        status_byte = data[4]
        if status_byte == 0x43:
            status = "Available"
        elif status_byte == 0x0B:
            status = "Busy"
        else:
            status = f"Unknown (0x{status_byte:02x})"

        with self._lock:
            device = self.discovered_devices.get(ip)
            if device and device.pcanywhere_data is not None:
                device.pcanywhere_data["status"] = status
                logger.debug(f"pcAnywhere: {ip} status: {status}")
