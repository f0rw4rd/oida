"""Passive DHCP traffic monitoring (DHCPPassiveListener)."""

import threading
import time
from datetime import datetime
from typing import Dict, Set

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import (
    compute_network_cidr,
    get_interface_networks,
    is_valid_discovered_ip,
    is_valid_mac,
    lookup_mac_vendor,
    normalize_mac,
    validate_interface,
    validate_timeout,
)
from oida.utils.ics_logger import get_module_logger
from oida.protocols.discovery.codecs.dhcp import (
    DHCP_ACK,
    DHCP_DISCOVER,
    DHCP_INFORM,
    DHCP_MSG_NAMES,
    DHCP_OFFER,
    DHCP_REQUEST,
)


logger = get_module_logger(__name__)


class DHCPPassiveListener:
    """Passive DHCP traffic listener.

    Captures DHCP Discover/Request/ACK to identify:
    - New devices joining the network
    - Device hostnames and vendor classes
    - DHCP servers

    Usage:
        # Live capture
        listener = DHCPPassiveListener(interface="eth0", timeout=30)
        devices = listener.scan()

        # Testing - feed packets directly
        listener = DHCPPassiveListener(interface="eth0")
        listener.feed_packet(mock_dhcp_packet)
    """

    PROTOCOL_NAME = "dhcp-passive"
    BPF_FILTER = "udp and (port 67 or port 68)"

    def __init__(
        self,
        interface: str,
        timeout: int = 30,
        nxc_logger=None,
    ):
        self.interface = validate_interface(interface)

        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self.dhcp_servers: Set[str] = set()
        self._lock = threading.Lock()
        self.nxc_logger = nxc_logger  # NXC-style logger for colored output

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Run discovery via live capture."""
        return self._live_capture()

    def _live_capture(self) -> Dict[str, DiscoveredDevice]:
        """Passively listen for DHCP traffic."""
        from scapy.all import AsyncSniffer, conf

        conf.verb = 0
        logger.debug(f"DHCP passive: Listening on {self.interface} for {self.timeout}s")

        sniffer = AsyncSniffer(
            iface=self.interface,
            filter=self.BPF_FILTER,
            prn=self._safe_process_packet,
            store=False,
        )

        try:
            sniffer.start()
            time.sleep(self.timeout)
        finally:
            try:
                sniffer.stop()
            except OSError as e:
                logger.debug(f"DHCP: Sniffer stop error: {e}")

        logger.debug(
            f"DHCP passive: {len(self.discovered_devices)} clients, "
            f"{len(self.dhcp_servers)} servers detected"
        )
        return self.discovered_devices

    def _safe_process_packet(self, packet) -> None:
        """Wrapper with error handling for packet processing."""
        try:
            if self.should_process_packet(packet):
                self.process_packet(packet)
        except Exception as e:
            logger.debug(f"DHCP packet parse error: {e}")

    def should_process_packet(self, packet) -> bool:
        """Check if packet is a DHCP packet."""
        from scapy.all import DHCP

        return DHCP in packet

    def process_packet(self, packet) -> None:
        """Process DHCP packet (alias for _process_dhcp)."""
        self._process_dhcp(packet)

    # Testing API
    def feed_packet(self, packet) -> None:
        """Feed single packet for testing."""
        self._safe_process_packet(packet)

    def feed_packets(self, packets) -> Dict[str, DiscoveredDevice]:
        """Feed multiple packets, return results."""
        for pkt in packets:
            self._safe_process_packet(pkt)
        return self.discovered_devices

    def _process_dhcp(self, packet) -> None:
        """Process DHCP packet and extract device info."""
        from scapy.all import BOOTP, DHCP

        try:
            bootp = packet[BOOTP]
            dhcp = packet[DHCP]

            # Get client MAC from BOOTP header
            client_mac = normalize_mac(bootp.chaddr[:6].hex(":"))
            if not is_valid_mac(client_mac):
                return

            # Parse DHCP options
            options = self._parse_dhcp_options(dhcp.options)
            msg_type = options.get("message-type", 0)

            if msg_type in (DHCP_DISCOVER, DHCP_REQUEST, DHCP_INFORM):
                # Client traffic - extract device info
                self._process_client(packet, client_mac, options, msg_type)

            elif msg_type in (DHCP_OFFER, DHCP_ACK):
                # Server traffic - track server and update client
                self._process_server_response(packet, client_mac, options)

        except Exception as e:
            logger.debug(f"DHCP parse error: {e}")

    def _process_client(self, packet, client_mac: str, options: Dict, msg_type: int) -> None:
        """Process DHCP client message (Discover/Request/Inform)."""
        with self._lock:
            hostname = options.get("hostname", "")
            vendor_class = options.get("vendor_class_id", "")
            requested_ip = options.get("requested_addr", "")
            param_list = options.get("param_req_list", [])
            client_id_raw = options.get("client_id", None)

            # Decode bytes if needed
            if isinstance(hostname, bytes):
                hostname = hostname.decode("utf-8", errors="ignore")
            if isinstance(vendor_class, bytes):
                vendor_class = vendor_class.decode("utf-8", errors="ignore")

            # Parse client ID (option 61)
            client_id = ""
            client_id_type = ""
            if client_id_raw:
                client_id, client_id_type = self._parse_client_id(client_id_raw)

            # Build discovery reason
            msg_name = DHCP_MSG_NAMES.get(msg_type, str(msg_type))
            reason = f"dhcp:{msg_name}"

            if client_mac in self.discovered_devices:
                device = self.discovered_devices[client_mac]
                device.last_seen = datetime.now().isoformat()
                # Update hostname if we got a new one
                if hostname and not device.name:
                    device.name = hostname
                # Add discovery reason if not already present
                if reason not in device.discovery_reasons:
                    device.discovery_reasons.append(reason)
                # Update client_id if we got one
                if client_id and device.dhcp_data:
                    device.dhcp_data["client_id"] = client_id
                    device.dhcp_data["client_id_type"] = client_id_type
            else:
                vendor = lookup_mac_vendor(client_mac)
                device = DiscoveredDevice(
                    mac_address=client_mac,
                    ip_addresses=[requested_ip] if requested_ip else [],
                    name=hostname,
                    manufacturer=vendor if vendor != "Unknown" else "",
                    discovered_by=["dhcp-passive"],
                    discovery_reasons=[reason],
                    first_seen=datetime.now().isoformat(),
                    last_seen=datetime.now().isoformat(),
                    dhcp_data={
                        "hostname": hostname,
                        "vendor_class": vendor_class,
                        "requested_ip": requested_ip,
                        "param_request_list": param_list,
                        "message_type": msg_name,
                        "client_id": client_id,
                        "client_id_type": client_id_type,
                    },
                )
                self.discovered_devices[client_mac] = device
                client_id_info = f" client_id={client_id}" if client_id else ""
                logger.debug(
                    f"DHCP: {client_mac} {msg_name} "
                    f"hostname={hostname} vendor={vendor_class}{client_id_info}"
                )

    def _process_server_response(self, packet, client_mac: str, options: Dict) -> None:
        """Process DHCP server response (Offer/ACK)."""
        from scapy.all import BOOTP, IP

        bootp = packet[BOOTP]
        ip_layer = packet[IP] if IP in packet else None

        # Server IP from DHCP option 54 or IP source
        server_ip = options.get("server_id", "")
        if not server_ip and ip_layer:
            server_ip = ip_layer.src

        # Offered/assigned IP
        offered_ip = bootp.yiaddr
        if offered_ip == "0.0.0.0":
            offered_ip = ""

        # Check for network mismatch (rogue DHCP detection)
        subnet_mask = options.get("subnet_mask", "")
        if subnet_mask and offered_ip:
            self._check_network_mismatch(offered_ip, subnet_mask, server_ip)

        with self._lock:
            # Track DHCP server (validate IP)
            if server_ip and is_valid_discovered_ip(server_ip, self.interface):
                if server_ip not in self.dhcp_servers:
                    self.dhcp_servers.add(server_ip)
                    logger.debug(f"DHCP: Server detected at {server_ip}")

                # Also add server as discovered device
                if server_ip not in [
                    d.ip_addresses[0] for d in self.discovered_devices.values() if d.ip_addresses
                ]:
                    server_device = DiscoveredDevice(
                        mac_address="",
                        ip_addresses=[server_ip],
                        name="",
                        device_type="DHCP Server",
                        discovered_by=["dhcp-passive"],
                        first_seen=datetime.now().isoformat(),
                        last_seen=datetime.now().isoformat(),
                        dhcp_data={
                            "is_server": True,
                            "server_ip": server_ip,
                        },
                    )
                    self.discovered_devices[f"ip:{server_ip}"] = server_device

            # Update client with assigned IP
            if client_mac in self.discovered_devices and offered_ip:
                device = self.discovered_devices[client_mac]
                if offered_ip not in device.ip_addresses:
                    device.ip_addresses.append(offered_ip)
                device.last_seen = datetime.now().isoformat()
                if device.dhcp_data:
                    device.dhcp_data["assigned_ip"] = offered_ip
                    device.dhcp_data["dhcp_server"] = server_ip

    def _parse_dhcp_options(self, options) -> Dict:
        """Parse DHCP options into a dictionary."""
        result = {}
        for opt in options:
            if isinstance(opt, tuple) and len(opt) >= 2:
                name, value = opt[0], opt[1]
                result[name] = value
            elif opt == "end":
                break
        return result

    def _parse_client_id(self, client_id_raw) -> tuple:
        """Parse DHCP client ID (option 61).

        Returns:
            tuple: (client_id_string, type_string)

        Client ID format:
        - Type 1 (Ethernet): First byte = 0x01, followed by MAC address
        - Type 0 or other: Arbitrary identifier (hostname, FQDN, GUID, etc.)
        """
        try:
            if isinstance(client_id_raw, bytes):
                data = client_id_raw
            elif isinstance(client_id_raw, str):
                return (client_id_raw, "string")
            else:
                return ("", "")

            if len(data) < 2:
                return ("", "")

            hw_type = data[0]

            if hw_type == 1 and len(data) >= 7:
                # Ethernet hardware address (type 1)
                mac = ":".join(f"{b:02x}" for b in data[1:7])
                return (mac, "mac")
            elif hw_type == 0:
                # String identifier
                try:
                    return (data[1:].decode("utf-8", errors="ignore").rstrip("\x00"), "string")
                except Exception:
                    return (data[1:].hex(), "hex")
            elif hw_type == 255:
                # GUID/UUID (common in Windows)
                if len(data) >= 17:
                    # Format as GUID
                    guid_bytes = data[1:17]
                    guid = (
                        f"{guid_bytes[0:4].hex()}-{guid_bytes[4:6].hex()}-"
                        f"{guid_bytes[6:8].hex()}-{guid_bytes[8:10].hex()}-"
                        f"{guid_bytes[10:16].hex()}"
                    )
                    return (guid, "guid")
                return (data[1:].hex(), "guid")
            else:
                # Other hardware type or unknown format
                # Try to decode as string, fallback to hex
                try:
                    decoded = data[1:].decode("utf-8", errors="ignore").rstrip("\x00")
                    if decoded.isprintable() and len(decoded) > 0:
                        return (decoded, f"type{hw_type}")
                except Exception as e:
                    logger.debug(f"DHCP: client_id UTF-8 decode failed: {e}")
                return (data[1:].hex(), f"type{hw_type}")

        except Exception as e:
            logger.debug(f"DHCP: client_id parse error: {e}")
            return ("", "")

    def _check_network_mismatch(self, offered_ip: str, subnet_mask: str, server_ip: str) -> None:
        """Check if DHCP offer network differs from local interface network.

        Args:
            offered_ip: IP address offered by DHCP server
            subnet_mask: Subnet mask from DHCP offer
            server_ip: DHCP server IP for logging
        """
        offered_network = compute_network_cidr(offered_ip, subnet_mask)
        if not offered_network:
            return

        local_networks = get_interface_networks(self.interface)
        local_cidrs = [cidr for _, cidr in local_networks]

        if not local_cidrs:
            # No local networks to compare against
            return

        if offered_network not in local_cidrs:
            msg = (
                f"DHCP offer network {offered_network} differs from "
                f"local network(s) {', '.join(local_cidrs)}"
            )
            if self.nxc_logger:
                self.nxc_logger.warning(msg)
            else:
                logger.warning(msg)
