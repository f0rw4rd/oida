"""Schneider Electric NetManage active discovery (NetManageScanner).

The wire format (XOR obfuscation, header, checksum, data blocks) lives in
codecs/netmanage.py; see its docstring for the protocol specification.

Usage:
    scanner = NetManageScanner(interface="eth0", timeout=5, active=True)
    devices = scanner.scan()
"""

import socket
import struct
import threading
import time
from datetime import datetime
from typing import Dict, Optional, Tuple

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import validate_interface, validate_timeout
from oida.utils.rate_limiter import sendto
from oida.utils.ics_logger import get_module_logger
from oida.protocols.discovery.codecs.netmanage import (
    CHECKSUM_OFFSET,
    CMD_REQUEST_PUBLISH,
    CMD_RESPONSE_PUBLISH,
    HEADER_SIZE,
    NETMANAGE_BROADCAST,
    NETMANAGE_RECV_PORT,
    NETMANAGE_SEND_PORT,
    NetManageDataBlock,
    NetManageDevice,
    NetManageHeader,
    calculate_checksum,
    parse_response_values,
    verify_checksum,
    xor_encode_decode,
)
from oida.protocols.discovery.passive.netmanage import NetManagePassiveListener


logger = get_module_logger(__name__)


class NetManageScanner:
    """Active NetManage device discovery scanner."""

    def __init__(
        self,
        interface: str,
        timeout: int = 5,
        active: bool = True,
        target: Optional[str] = None,
    ):
        """Initialize scanner.

        Args:
            interface: Network interface to use
            timeout: Discovery timeout in seconds
            active: If True, send discovery requests
            target: Optional target IP (default: broadcast)
        """
        self.interface = validate_interface(interface)
        self.timeout = validate_timeout(timeout)
        self.active = active
        self.target = target or NETMANAGE_BROADCAST
        self.discovered_devices: Dict[str, NetManageDevice] = {}
        self._lock = threading.Lock()

    def _create_discovery_request(self, mac_filter: str = "FF:FF:FF:FF:FF:FF") -> bytes:
        """Create a discovery request packet.

        Args:
            mac_filter: MAC address filter (FF:FF:FF:FF:FF:FF for all)

        Returns:
            Encoded packet ready to send
        """
        # Create header
        header = NetManageHeader(
            mac_address=mac_filter,
            command=CMD_REQUEST_PUBLISH,
            version=1,
            checksum=0,  # Will be calculated
            size_of_all=HEADER_SIZE,  # Just header, no data block
        )

        packet = bytearray(header.to_bytes())

        # Calculate and set checksum
        checksum = calculate_checksum(packet)
        struct.pack_into("<H", packet, CHECKSUM_OFFSET, checksum)

        # XOR encode
        return xor_encode_decode(bytes(packet))

    def _parse_response(self, data: bytes, addr: Tuple[str, int]) -> Optional[NetManageDevice]:
        """Parse a NetManage response packet.

        Args:
            data: Raw received data
            addr: Source address (ip, port)

        Returns:
            NetManageDevice or None if invalid
        """
        ip = addr[0]

        # Decode XOR
        decoded = xor_encode_decode(data)

        # Parse header
        header = NetManageHeader.from_bytes(decoded)
        if not header:
            logger.debug(f"Invalid header from {ip}")
            return None

        # Verify checksum
        if not verify_checksum(decoded):
            logger.debug(f"Checksum mismatch from {ip}")
            # Continue anyway - some implementations may have bugs

        # Check if it's a response
        if header.command != CMD_RESPONSE_PUBLISH:
            logger.debug(f"Not a response from {ip}: cmd={header.command_name}")
            return None

        # Parse data block if present
        values = []
        if len(decoded) > HEADER_SIZE:
            data_block = NetManageDataBlock.from_bytes(decoded, HEADER_SIZE)
            if data_block:
                values = data_block.get_string_values()

        # Parse values into fields
        fields = parse_response_values(values)

        # Create device
        device = NetManageDevice(
            ip_address=ip,
            mac_address=header.mac_address,
            device_name=fields.get("device_name", ""),
            device_type=fields.get("device_type", ""),
            firmware_version=fields.get("firmware_version", ""),
            serial_number=fields.get("serial_number", ""),
            boot_mode=fields.get("boot_mode", ""),
            ip_mode="DHCP" if fields.get("ip_mode") == "1" else "Static",
            subnet_mask=fields.get("subnet_mask", ""),
            gateway=fields.get("gateway", ""),
            netbios_name=fields.get("netbios_name", ""),
            protocol_version=header.version,
            raw_values=values,
        )

        return device

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Perform NetManage discovery scan.

        Returns:
            Dict mapping IP addresses to DiscoveredDevice
        """
        sock = None
        try:
            # Create UDP socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.settimeout(1.0)

            # Bind to receive port
            sock.bind(("", NETMANAGE_RECV_PORT))

            # Try to bind to interface
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.interface.encode())
            except (OSError, AttributeError) as e:
                logger.debug(f"SO_BINDTODEVICE failed for {self.interface}: {e}")

            # Send discovery request (if active mode)
            if self.active:
                request = self._create_discovery_request()
                sendto(sock, request, (self.target, NETMANAGE_SEND_PORT))
                logger.debug(f"Sent NetManage discovery to {self.target}:{NETMANAGE_SEND_PORT}")

            # Collect responses
            start_time = time.time()
            while time.time() - start_time < self.timeout:
                try:
                    data, addr = sock.recvfrom(4096)
                    device = self._parse_response(data, addr)
                    if device:
                        with self._lock:
                            key = device.ip_address
                            if key in self.discovered_devices:
                                self.discovered_devices[key].last_seen = datetime.now()
                            else:
                                self.discovered_devices[key] = device
                                logger.info(
                                    f"Discovered: {device.ip_address} - "
                                    f"{device.device_name or device.mac_address}"
                                )
                except TimeoutError:
                    continue
                except OSError as e:
                    logger.debug(f"Receive error: {e}")

        except OSError as e:
            logger.error(f"Socket error: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except OSError as e:
                    logger.debug(f"sock.close(): {e}")

        # Convert to DiscoveredDevice
        return {ip: dev.to_discovered_device() for ip, dev in self.discovered_devices.items()}

    def get_raw_devices(self) -> Dict[str, NetManageDevice]:
        """Get raw NetManageDevice objects with full details."""
        return self.discovered_devices.copy()


# Convenience functions for quick discovery
def discover_netmanage(
    interface: str = "eth0",
    timeout: int = 5,
    active: bool = True,
) -> Dict[str, DiscoveredDevice]:
    """Quick NetManage discovery.

    Args:
        interface: Network interface
        timeout: Discovery timeout
        active: Send discovery requests (True) or passive listen (False)

    Returns:
        Dict of discovered devices
    """
    if active:
        scanner = NetManageScanner(interface=interface, timeout=timeout, active=True)
    else:
        scanner = NetManagePassiveListener(interface=interface, timeout=timeout)

    return scanner.scan()
