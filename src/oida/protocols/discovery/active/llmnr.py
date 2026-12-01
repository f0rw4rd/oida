"""LLMNR (Windows local name resolution) scanner (LLMNRScanner)."""

import socket
import threading
import time
from datetime import datetime
from typing import Dict, Optional

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import (
    bind_socket_to_interface,
    get_interface_ip,
    get_interface_network,
    validate_interface,
    validate_subnet,
    validate_timeout,
)
from oida.utils.rate_limiter import sendto
from oida.utils.ics_logger import get_module_logger


logger = get_module_logger(__name__)


class LLMNRScanner:
    """LLMNR (Link-Local Multicast Name Resolution) scanner

    Microsoft's alternative to mDNS for local name resolution.
    Multicast address: 224.0.0.252:5355 (IPv4)
    """

    LLMNR_MULTICAST_ADDR = "224.0.0.252"
    LLMNR_PORT = 5355

    def __init__(self, interface: str, subnet: Optional[str] = None, timeout: int = 10):
        self.interface = validate_interface(interface)
        self.subnet = validate_subnet(subnet)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Send LLMNR queries to discover Windows hosts"""
        try:
            # Get hosts to query from subnet
            target_subnet = self.subnet
            if not target_subnet:
                target_subnet = get_interface_network(self.interface)

            if target_subnet:
                # Active: Query each host individually
                self._active_scan(target_subnet)

            # Also do passive listening for LLMNR traffic
            self._passive_listen()

            logger.info(f"LLMNR found {len(self.discovered_devices)} devices")

        except Exception as e:
            logger.error(f"LLMNR error: {e}")

        return self.discovered_devices

    def _passive_listen(self) -> None:
        """Listen for LLMNR queries/responses on multicast"""
        # Get interface IP for multicast membership
        iface_ip = get_interface_ip(self.interface)
        if not iface_ip:
            logger.debug(f"LLMNR: Could not get IP for {self.interface}, skipping passive")
            return

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.settimeout(2.0)

                # Bind to interface - prefer SO_BINDTODEVICE, fall back to IP
                if bind_socket_to_interface(sock, self.interface):
                    try:
                        sock.bind(("", self.LLMNR_PORT))
                    except OSError:
                        sock.bind(("", 0))
                else:
                    try:
                        sock.bind((iface_ip, self.LLMNR_PORT))
                    except OSError:
                        sock.bind((iface_ip, 0))

                # Join multicast group on specific interface
                try:
                    mreq = socket.inet_aton(self.LLMNR_MULTICAST_ADDR) + socket.inet_aton(iface_ip)
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                except OSError as e:
                    # Multicast join may fail on some interfaces
                    logger.debug(f"LLMNR: IP_ADD_MEMBERSHIP join failed: {e}")

                start_time = time.time()
                while time.time() - start_time < min(self.timeout, 5):
                    try:
                        data, addr = sock.recvfrom(1024)
                        self._parse_llmnr_response(data, addr[0])
                    except TimeoutError:
                        continue
                    except OSError:
                        pass  # Network error during receive
            finally:
                sock.close()

        except Exception as e:
            logger.debug(f"LLMNR passive listen error: {e}")

    def _active_scan(self, subnet: str) -> None:
        """Send LLMNR queries to hosts in subnet"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.settimeout(0.5)

                # Try to bind to interface
                try:
                    sock.setsockopt(
                        socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.interface.encode()
                    )
                except (OSError, AttributeError) as e:
                    logger.debug(
                        f"sock.setsockopt(: {e}"
                    )  # SO_BINDTODEVICE may not be available or permitted

                # Build LLMNR queries using Scapy's DNS layer
                from scapy.layers.dns import DNS, DNSQR

                transaction_id = 0x1234

                # Query for "WPAD" (common Windows name)
                query = DNS(
                    id=transaction_id,
                    qr=0,
                    rd=0,
                    qd=DNSQR(qname="WPAD", qtype="A", qclass="IN"),
                )
                sendto(sock, bytes(query), (self.LLMNR_MULTICAST_ADDR, self.LLMNR_PORT))

                # Also query for common hostnames with delays for OT safety
                common_names = ["WORKSTATION", "DESKTOP", "SERVER", "PC"]
                for name in common_names:
                    # 200ms delay between queries to avoid packet bursts
                    time.sleep(0.2)
                    query = DNS(
                        id=transaction_id,
                        qr=0,
                        rd=0,
                        qd=DNSQR(qname=name, qtype="A", qclass="IN"),
                    )
                    sendto(sock, bytes(query), (self.LLMNR_MULTICAST_ADDR, self.LLMNR_PORT))

                # Collect responses
                start_time = time.time()
                while time.time() - start_time < min(self.timeout, 5):
                    try:
                        data, addr = sock.recvfrom(1024)
                        self._parse_llmnr_response(data, addr[0])
                    except TimeoutError:
                        continue
                    except OSError:
                        pass  # Network error during receive
            finally:
                sock.close()

        except Exception as e:
            logger.debug(f"LLMNR active scan error: {e}")

    def _parse_llmnr_response(self, data: bytes, ip: str) -> None:
        """Parse LLMNR response packet using Scapy's DNS layer"""
        try:
            from scapy.layers.dns import DNS

            if len(data) < 12:
                return

            dns_resp = DNS(data)

            transaction_id = dns_resp.id
            is_response = bool(dns_resp.qr)

            # Extract name from query section or answer section
            name = ""
            if dns_resp.qd:
                qname = dns_resp.qd.qname
                if isinstance(qname, bytes):
                    name = qname.decode("ascii", errors="ignore").rstrip(".")
                else:
                    name = str(qname).rstrip(".")

            # A query's qname is the name being looked up, not the sender.
            if not is_response:
                return

            if name and ip:
                llmnr_data = {
                    "name": name,
                    "is_response": is_response,
                    "transaction_id": transaction_id,
                }

                with self._lock:
                    if ip not in self.discovered_devices:
                        device = DiscoveredDevice(
                            ip_addresses=[ip],
                            name=name,
                            discovered_by=["llmnr"],
                            first_seen=datetime.now().isoformat(),
                            last_seen=datetime.now().isoformat(),
                            llmnr_data=llmnr_data,
                        )
                        self.discovered_devices[ip] = device
                    else:
                        device = self.discovered_devices[ip]
                        device.llmnr_data = llmnr_data
                        if not device.name:
                            device.name = name
                        device.last_seen = datetime.now().isoformat()
                        if "llmnr" not in device.discovered_by:
                            device.discovered_by.append("llmnr")

        except Exception as e:
            logger.debug(f"Error parsing LLMNR response: {e}")
