"""Network helpers for the discovery module.

Contains:
- Interface helpers: IPv4/IPv6 addresses, networks, broadcast addresses, capabilities
- MAC / IPv6 helpers: normalization, EUI-64 conversion, vendor lookup
- Socket helpers: create_udp_socket, bind_socket_to_interface
- Argument validation and hex dump helpers
- Link-local multicast address constants (SSDP, IPv6 all-nodes/all-routers)

Stdlib + oida.utils only: imported eagerly by the package ``__init__``.
"""

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import List, Optional

from oida.utils import iface_info as _iface_info
from oida.utils.ics_logger import get_module_logger


logger = get_module_logger(__name__)


class _IfaceInfoAdapter:
    """Adapter exposing the psutil-based iface_info module through the same
    surface the discovery code uses for the old lazy netifaces module:

    - ``_netifaces()`` -> the iface_info module (attrs resolved at call time so
      test patches on iface_info take effect)

    This keeps netutil.py consistent with cli_runner.py / active/mdns.py, which already
    bind ``from ...utils import iface_info as _netifaces``.
    """

    def __call__(self):
        return _iface_info


_netifaces = _IfaceInfoAdapter()


def hex_dump(data: bytes, width: int = 16) -> str:
    """Format bytes as hex dump with ASCII representation.

    Args:
        data: Raw bytes to format
        width: Number of bytes per line (default: 16)

    Returns:
        Formatted hex dump string with offset, hex, and ASCII columns
    """
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i : i + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"  {i:04x}: {hex_part:<{width * 3}} {ascii_part}")
    return "\n".join(lines) if lines else "  (empty)"


def validate_timeout(timeout: float, name: str = "timeout") -> float:
    """Validate and return a timeout value.

    Args:
        timeout: Timeout value to validate
        name: Parameter name for error messages

    Returns:
        Validated timeout value

    Raises:
        ValueError: If timeout is invalid
    """
    if timeout is None:
        raise ValueError(f"{name} cannot be None")
    if timeout <= 0:
        raise ValueError(f"{name} must be positive, got {timeout}")
    if timeout > 3600:
        logger.warning(f"{name} is very large ({timeout}s), this may cause issues")
    return float(timeout)


def validate_subnet(subnet: Optional[str]) -> Optional[str]:
    """Validate a subnet CIDR notation string.

    Args:
        subnet: Subnet in CIDR notation (e.g., "192.168.1.0/24")

    Returns:
        Validated subnet string or None

    Raises:
        ValueError: If subnet is invalid
    """
    if subnet is None or subnet == "":
        return None
    try:
        network = ipaddress.IPv4Network(subnet, strict=False)
        return str(network)
    except (ValueError, TypeError) as e:
        raise ValueError(f"Invalid subnet '{subnet}': {e}")


def validate_interface(interface: str) -> str:
    """Validate a network interface name.

    Args:
        interface: Network interface name

    Returns:
        Validated interface name

    Raises:
        ValueError: If interface is invalid
    """
    if not interface:
        raise ValueError("Interface name cannot be empty")
    # Basic sanity check - interface names are usually short alphanumeric with optional numbers
    if len(interface) > 64:
        raise ValueError(f"Interface name too long: {len(interface)} chars")
    return interface


def lookup_mac_vendor(mac_address: str) -> str:
    """Look up MAC address vendor - wrapper around utils.mac_lookup.

    Never raises: the string comes straight off the wire (scapy link-layer
    fields on hostile frames, BOOTP chaddr, xknx DIBs) and manuf2 raises
    ValueError on unparseable input. A corrupt MAC must degrade to
    "Unknown", not abort discovery -- LLDPScanner._generate_statistics
    calls this once per device inside the top-level discover() try, so one
    malformed frame used to lose the whole report (statistics AND
    _report_findings) even though every device had already been found.
    """
    if not mac_address:
        return "Unknown"
    from oida.utils.ics_logger import mac_lookup

    try:
        return mac_lookup(mac_address) or "Unknown"
    except (ValueError, TypeError) as e:
        logger.debug(f"MAC vendor lookup failed for {mac_address!r}: {e}")
        return "Unknown"


def is_valid_discovered_ip(ip_addr: str, interface: Optional[str] = None) -> bool:
    """Check if an IP address is valid for discovery results.

    Filters out:
    - Broadcast addresses (255.x.x.x, x.x.x.255)
    - Zero addresses (0.0.0.0)
    - Local interface IPs (if interface provided)
    - Loopback addresses (127.x.x.x)

    Args:
        ip_addr: IP address to validate
        interface: Optional interface name to check for local IPs

    Returns:
        True if IP should be included in discovery results
    """
    if not ip_addr:
        return False

    # Broadcast addresses
    if ip_addr.startswith("255."):
        return False

    # Zero address
    if ip_addr == "0.0.0.0":
        return False

    # Loopback
    if ip_addr.startswith("127."):
        return False

    # Check if it's the local interface IP
    if interface:
        local_ip = get_interface_ip(interface)
        if local_ip and ip_addr == local_ip:
            return False

        # Also check all IPs on the interface
        local_ips = get_interface_ips(interface)
        if ip_addr in local_ips:
            return False

    return True


def normalize_ipv6(ipv6: str) -> str:
    """Normalize IPv6 address to standard compressed format.

    Removes leading zeros and applies standard compression.
    Handles zone IDs (e.g., fe80::1%eth0) by stripping them.

    Examples:
        fe80::0280:f4ff:fe0c:7be0 -> fe80::280:f4ff:fe0c:7be0
        fe80::0001:0002:0003:0004 -> fe80::1:2:3:4

    Args:
        ipv6: IPv6 address string (may include zone ID)

    Returns:
        Normalized IPv6 address or original string if invalid
    """
    if not ipv6:
        return ipv6

    try:
        # Strip zone ID (e.g., %eth0) before parsing
        addr_part = ipv6.split("%")[0]
        addr = ipaddress.ip_address(addr_part)
        return str(addr)
    except (ValueError, TypeError):
        # Return original if not a valid IPv6
        return ipv6


def normalize_mac(mac: str) -> str:
    """Normalize MAC address to lowercase colon-separated format.

    Handles various formats:
    - Colon-separated: 00:11:22:33:44:55
    - Dash-separated: 00-11-22-33-44-55
    - Cisco format: 0011.2233.4455

    Args:
        mac: MAC address in any common format. Scapy hands back raw ``bytes``
            for link-layer fields whose declared length is not 6 (a hostile or
            broken ARP frame can set ``hwlen`` to anything), so bytes are
            accepted defensively.

    Returns:
        Normalized MAC (lowercase, colon-separated) or empty string if invalid
    """
    if not mac:
        return ""

    if isinstance(mac, (bytes, bytearray)):
        # Only a genuine 6-octet address is a MAC; anything else is junk from a
        # malformed frame and must be rejected rather than reinterpreted.
        return ":".join(f"{b:02x}" for b in mac) if len(mac) == 6 else ""

    if not isinstance(mac, str):
        return ""

    # Remove whitespace
    mac = mac.strip()

    # Handle different separators
    mac = mac.replace("-", ":").replace(".", "")

    # Handle Cisco format (no separators after dots removed)
    if ":" not in mac and len(mac) == 12:
        # Insert colons: aabbccddeeff -> aa:bb:cc:dd:ee:ff
        mac = ":".join(mac[i : i + 2] for i in range(0, 12, 2))

    return mac.lower()


def is_valid_mac(mac: str) -> bool:
    """Check if MAC address is valid for discovery results.

    Filters out:
    - Broadcast addresses (ff:ff:ff:ff:ff:ff)
    - Zero addresses (00:00:00:00:00:00)
    - IPv4 multicast MACs (01:00:5e:xx:xx:xx)
    - IPv6 multicast MACs (33:33:xx:xx:xx:xx)

    Args:
        mac: MAC address to validate

    Returns:
        True if MAC should be included in discovery results
    """
    if not mac:
        return False

    mac = normalize_mac(mac)

    # Check format: must be 6 colon-separated hex pairs
    parts = mac.split(":")
    if len(parts) != 6:
        return False

    # Validate each part is valid hex
    try:
        for part in parts:
            if len(part) != 2:
                return False
            int(part, 16)
    except ValueError as e:
        logger.debug(f"Invalid hex component in MAC '{mac}': {e}")
        return False

    # Broadcast address
    if mac == "ff:ff:ff:ff:ff:ff":
        return False

    # Zero address
    if mac == "00:00:00:00:00:00":
        return False

    # IPv4 multicast (01:00:5e:xx:xx:xx)
    if mac.startswith("01:00:5e:"):
        return False

    # IPv6 multicast (33:33:xx:xx:xx:xx)
    if mac.startswith("33:33:"):
        return False

    return True


def get_interface_ips(interface: str) -> List[str]:
    """Get all IPv4 addresses assigned to an interface.

    Args:
        interface: Network interface name

    Returns:
        List of IPv4 addresses

    Raises:
        ValueError: If interface not found or has no IPv4 addresses
        RuntimeError: If unable to query interface
    """
    ips = []
    try:
        addrs = _netifaces().ifaddresses(interface)
        if _netifaces().AF_INET in addrs:
            for addr_info in addrs[_netifaces().AF_INET]:
                if "addr" in addr_info:
                    ips.append(addr_info["addr"])
        if not ips:
            raise ValueError(f"Interface '{interface}' has no IPv4 addresses")
        return ips
    except ValueError:
        raise  # Re-raise ValueError as-is
    except Exception as e:
        raise RuntimeError(f"Failed to get IPs for interface '{interface}': {e}") from e


def is_interface_up(interface: str) -> bool:
    """Check if a network interface is up and has a valid state.

    Returns True if interface exists and is operationally up.
    Uses cross-platform detection via platform_compat.
    """
    try:
        from oida.utils.platform_compat import get_interface_state

        state = get_interface_state(interface)
        if state is not None:
            return state == "up"
        # Final fallback: check if interface exists in netifaces
        return interface in _netifaces().interfaces()
    except Exception as e:
        logger.debug(f"Could not check interface state for {interface}: {e}")
        return False


def get_interface_ip(interface: str) -> str:
    """Get the IPv4 address of an interface.

    Args:
        interface: Network interface name

    Returns:
        IPv4 address string

    Raises:
        ValueError: If interface not found or has no IPv4 address
        RuntimeError: If unable to query interface
    """
    try:
        addrs = _netifaces().ifaddresses(interface)
        if _netifaces().AF_INET in addrs:
            for addr_info in addrs[_netifaces().AF_INET]:
                ip = addr_info.get("addr")
                if ip:
                    return ip
        raise ValueError(f"Interface '{interface}' has no IPv4 address")
    except ValueError:
        raise  # Re-raise ValueError as-is
    except Exception as e:
        raise RuntimeError(f"Failed to get IP for interface '{interface}': {e}") from e


def bind_socket_to_interface(sock, interface: str) -> bool:
    """Bind socket to a specific network interface.

    Uses SO_BINDTODEVICE on Linux (requires root or CAP_NET_RAW).
    Returns True if successful, False otherwise.
    """
    try:
        # SO_BINDTODEVICE binds to interface, receives all traffic on it
        # including broadcasts - unlike IP binding which may miss broadcasts
        SO_BINDTODEVICE = 25  # Linux-specific
        sock.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, interface.encode())
        logger.debug(f"Bound socket to interface {interface} via SO_BINDTODEVICE")
        return True
    except (OSError, AttributeError) as e:
        logger.debug(f"SO_BINDTODEVICE failed for {interface}: {e}")
        return False


def create_udp_socket(
    interface: str,
    timeout: float = 2.0,
    broadcast: bool = False,
    multicast_ttl: int = 0,
    bind_port: int = 0,
    reuse_addr: bool = True,
) -> socket.socket:
    """Create and configure a UDP socket with interface binding.

    Centralizes common UDP socket setup used by discovery scanners.

    Args:
        interface: Network interface to bind to
        timeout: Socket timeout in seconds
        broadcast: Enable SO_BROADCAST for broadcast packets
        multicast_ttl: Multicast TTL (0 = disabled)
        bind_port: Port to bind to (0 = any available)
        reuse_addr: Enable SO_REUSEADDR

    Returns:
        Configured socket ready for use

    Raises:
        OSError: If socket creation fails
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)

    if reuse_addr:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    if broadcast:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

    if multicast_ttl > 0:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, multicast_ttl)

    sock.settimeout(timeout)

    # Try SO_BINDTODEVICE first (works for broadcast responses)
    bound_to_device = bind_socket_to_interface(sock, interface)

    if bound_to_device:
        # SO_BINDTODEVICE worked - bind to any address on this interface
        if bind_port:
            try:
                sock.bind(("", bind_port))
            except OSError:
                sock.bind(("", 0))
    else:
        # Fallback: bind to interface IP (may miss some broadcasts)
        bind_ip = get_interface_ip(interface)
        if bind_ip:
            try:
                sock.bind((bind_ip, bind_port))
            except OSError:
                sock.bind((bind_ip, 0))

    return sock


def compute_network_cidr(ip: str, netmask: str) -> Optional[str]:
    """Compute network CIDR from IP + subnet mask.

    Args:
        ip: IP address (e.g., "10.0.0.50")
        netmask: Subnet mask (e.g., "255.255.255.0")

    Returns:
        Network CIDR string (e.g., "10.0.0.0/24") or None if invalid
    """
    if not ip or not netmask:
        return None
    try:
        return str(ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False))
    except (ValueError, TypeError) as e:
        logger.debug(f"Invalid IP/netmask {ip}/{netmask}: {e}")
        return None


def get_interface_network(interface: str) -> Optional[str]:
    """Get the first network CIDR for an interface (for compatibility)."""
    networks = get_interface_networks(interface)
    return networks[0][1] if networks else None  # Return just the CIDR


def get_interface_networks(interface: str) -> list:
    """Get all network CIDRs for an interface.

    Returns list of (ip_address, network_cidr) tuples for all configured IPv4 addresses.
    Example: [("192.168.1.5", "192.168.1.0/24"), ("10.0.0.1", "10.0.0.0/24")]

    Args:
        interface: Network interface name

    Returns:
        List of (ip_address, network_cidr) tuples

    Raises:
        ValueError: If interface not found or has no networks
        RuntimeError: If unable to query interface
    """
    networks = []
    try:
        addrs = _netifaces().ifaddresses(interface)
        if _netifaces().AF_INET in addrs:
            for addr_info in addrs[_netifaces().AF_INET]:
                ip = addr_info.get("addr")
                netmask = addr_info.get("netmask")
                if ip and netmask and not ip.startswith("127."):
                    # Convert to CIDR
                    network = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
                    networks.append((ip, str(network)))
        if not networks:
            raise ValueError(f"Interface '{interface}' has no configured IPv4 networks")
        return networks
    except ValueError:
        raise  # Re-raise ValueError as-is
    except Exception as e:
        raise RuntimeError(f"Failed to get networks for interface '{interface}': {e}") from e


def mac_to_eui64(mac_address: str) -> Optional[str]:
    """Convert MAC address to IPv6 EUI-64 link-local address.

    EUI-64 format: Insert ff:fe in middle and flip 7th bit (U/L bit).
    Example: 00:11:22:33:44:55 -> fe80::211:22ff:fe33:4455

    Used to derive likely IPv6 addresses from known MACs (ARP, LLDP, etc.)
    """
    if not mac_address:
        return None

    try:
        # Normalize MAC
        mac = mac_address.lower().replace("-", ":").replace(".", ":")
        parts = mac.split(":")

        if len(parts) != 6:
            return None

        # Convert to bytes
        mac_bytes = [int(p, 16) for p in parts]

        # Flip 7th bit (U/L bit) of first byte
        mac_bytes[0] ^= 0x02

        # Build EUI-64: insert ff:fe in the middle
        # Format: XX:XX:XX:ff:fe:XX:XX:XX
        eui64 = [
            mac_bytes[0],
            mac_bytes[1],
            mac_bytes[2],
            0xFF,
            0xFE,
            mac_bytes[3],
            mac_bytes[4],
            mac_bytes[5],
        ]

        # Build IPv6 link-local address
        # fe80::XXXX:XXff:feXX:XXXX
        ipv6 = "fe80::{:02x}{:02x}:{:02x}ff:fe{:02x}:{:02x}{:02x}".format(
            eui64[0], eui64[1], eui64[2], eui64[5], eui64[6], eui64[7]
        )

        # Normalize to remove leading zeros (e.g., 0280 -> 280)
        return normalize_ipv6(ipv6)
    except (ValueError, IndexError):
        # Invalid MAC format
        return None


def eui64_to_mac(ipv6_address: str) -> Optional[str]:
    """Extract MAC address from IPv6 EUI-64 link-local address.

    Reverse of mac_to_eui64. Only works for link-local addresses (fe80::)
    that use EUI-64 format (contain ff:fe in the middle).

    Example: fe80::280:f4ff:fe0c:7be0 -> 00:80:f4:0c:7b:e0
    """
    if not ipv6_address:
        return None

    try:
        addr = ipaddress.ip_address(ipv6_address.split("%")[0])  # Remove %interface

        if not isinstance(addr, ipaddress.IPv6Address):
            return None

        # Only link-local addresses use EUI-64 reliably
        if not addr.is_link_local:
            return None

        # Get the interface ID (last 64 bits)
        packed = addr.packed
        iid = packed[8:16]  # Interface ID bytes

        # Check for ff:fe pattern (EUI-64 marker)
        if iid[3] != 0xFF or iid[4] != 0xFE:
            return None

        # Extract MAC: remove ff:fe and flip 7th bit
        mac_bytes = [
            iid[0] ^ 0x02,  # Flip U/L bit
            iid[1],
            iid[2],
            iid[5],
            iid[6],
            iid[7],
        ]

        return "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}".format(*mac_bytes)
    except (ValueError, IndexError) as e:
        logger.debug(f"EUI-64 to MAC conversion failed for '{ipv6_address}': {e}")
        return None


def get_interface_ipv6(interface: str) -> List[str]:
    """Get IPv6 addresses for an interface.

    Args:
        interface: Network interface name

    Returns:
        List of IPv6 address strings

    Raises:
        ValueError: If interface not found or has no IPv6 addresses
        RuntimeError: If unable to query interface
    """
    try:
        addrs = _netifaces().ifaddresses(interface)
        ipv6_addrs = []

        if _netifaces().AF_INET6 in addrs:
            for addr_info in addrs[_netifaces().AF_INET6]:
                ip = addr_info.get("addr", "")
                # Remove interface suffix (e.g., %eth0)
                if "%" in ip:
                    ip = ip.split("%")[0]
                if ip and not ip.startswith("::1"):
                    ipv6_addrs.append(ip)

        if not ipv6_addrs:
            raise ValueError(f"Interface '{interface}' has no IPv6 addresses")
        return ipv6_addrs
    except ValueError:
        raise  # Re-raise ValueError as-is
    except Exception as e:
        raise RuntimeError(f"Failed to get IPv6 for interface '{interface}': {e}") from e


@dataclass
class InterfaceCapabilities:
    """Interface address capabilities and scanner compatibility."""

    interface: str
    has_ipv4: bool = False
    has_ipv6: bool = False
    has_ipv6_global: bool = False  # Non-link-local IPv6
    has_mac: bool = False
    ipv4_address: Optional[str] = None
    ipv6_addresses: List[str] = field(default_factory=list)
    mac_address: Optional[str] = None


def check_interface_capabilities(interface: str) -> InterfaceCapabilities:
    """Check interface for IPv4/IPv6 addresses and determine scanner compatibility.

    Args:
        interface: Network interface name (e.g., "eth0", "enp0s3")

    Returns:
        InterfaceCapabilities with address info and scanner compatibility

    Raises:
        ValueError: If interface not found
        RuntimeError: If unable to query interface

    Example:
        >>> caps = check_interface_capabilities("eth0")
        >>> if caps.has_ipv4:
        ...     # Can run IPv4-based scans
        ...     pass
    """
    if interface not in _netifaces().interfaces():
        raise ValueError(f"Interface '{interface}' not found")

    caps = InterfaceCapabilities(interface=interface)

    try:
        addrs = _netifaces().ifaddresses(interface)

        # Check MAC
        if _netifaces().AF_LINK in addrs:
            for addr_info in addrs[_netifaces().AF_LINK]:
                mac = addr_info.get("addr", "")
                if mac and mac != "00:00:00:00:00:00":
                    caps.has_mac = True
                    caps.mac_address = mac.lower()
                    break

        # Check IPv4
        if _netifaces().AF_INET in addrs:
            for addr_info in addrs[_netifaces().AF_INET]:
                ip = addr_info.get("addr")
                if ip and not ip.startswith("127."):
                    caps.has_ipv4 = True
                    if caps.ipv4_address is None:
                        caps.ipv4_address = ip  # Use first non-loopback IPv4

        # Check IPv6
        if _netifaces().AF_INET6 in addrs:
            for addr_info in addrs[_netifaces().AF_INET6]:
                ip = addr_info.get("addr", "")
                # Remove interface suffix (e.g., %eth0)
                if "%" in ip:
                    ip = ip.split("%")[0]
                if ip and not ip.startswith("::1"):
                    caps.has_ipv6 = True
                    caps.ipv6_addresses.append(ip)
                    # Check for global (non-link-local) address
                    if not ip.startswith("fe80"):
                        caps.has_ipv6_global = True

        return caps
    except ValueError:
        raise  # Re-raise ValueError as-is
    except Exception as e:
        raise RuntimeError(f"Failed to check interface '{interface}': {e}") from e


# SSDP constants
SSDP_MULTICAST_ADDR = "239.255.255.250"


SSDP_PORT = 1900


SSDP_MX = 3


# IPv6 discovery constants (from blog: IPv6 - The Forgotten OT Attack Surface)
IPV6_ALL_NODES = "ff02::1"  # All nodes on link


IPV6_ALL_ROUTERS = "ff02::2"  # All routers on link


def get_all_broadcast_addresses(interface: str, subnet: Optional[str] = None) -> List[str]:
    """Get all broadcast addresses for discovery on an interface.

    Returns both subnet-specific broadcasts and the global broadcast (255.255.255.255)
    to reach devices on different subnets connected to the same L2 segment.

    Args:
        interface: Network interface name
        subnet: Optional specific subnet to include

    Returns:
        List of unique broadcast addresses to send to
    """
    broadcasts = set()

    # Always include global broadcast for L2-reachable devices on other subnets
    broadcasts.add("255.255.255.255")

    # Add subnet-specific broadcast if provided
    if subnet:
        try:
            network = ipaddress.IPv4Network(subnet, strict=False)
            broadcasts.add(str(network.broadcast_address))
        except (ValueError, TypeError) as e:
            logger.debug(f"core: subnet parse failed ({subnet!r}): {e}")

    # Add broadcasts for all networks configured on the interface
    for _, net_cidr in get_interface_networks(interface):
        try:
            network = ipaddress.IPv4Network(net_cidr, strict=False)
            broadcasts.add(str(network.broadcast_address))
        except (ValueError, TypeError) as e:
            logger.debug(f"core: interface-network CIDR parse failed ({net_cidr!r}): {e}")

    return list(broadcasts)


def check_ip_in_network_scope(
    ip: str,
    interface_network: Optional[str] = None,
    interface: Optional[str] = None,
) -> tuple:
    """Check if an IP address is reachable from the current interface.

    This detects devices that are not directly reachable from the current
    interface configuration - they would require routing to communicate with.
    This can indicate: misconfigured devices, multi-homed systems, VLAN leakage,
    or network segmentation issues.

    Args:
        ip: IP address to check (IPv4 or IPv6)
        interface_network: Network CIDR (e.g., "10.0.0.0/24") - if provided, used directly
        interface: Interface name - if provided, network is auto-detected

    Returns:
        Tuple of (reachable: bool, reason: str)
        - (True, "") if IP is directly reachable from interface
        - (False, reason) if IP is unreachable without routing

    Example:
        >>> check_ip_in_network_scope("192.168.0.45", interface_network="10.0.0.0/24")
        (False, "IP 192.168.0.45 not reachable from 10.0.0.0/24 (requires routing)")

        >>> check_ip_in_network_scope("10.0.0.100", interface="eth0")
        (True, "")
    """
    if not ip:
        return (True, "")  # No IP to check

    # Skip special addresses
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast:
            return (True, "")  # These are always "in scope"
    except ValueError:
        return (True, "")  # Invalid IP, skip check

    # Get the interface network if not provided
    network_cidr = interface_network
    if not network_cidr and interface:
        network_cidr = get_interface_network(interface)

    if not network_cidr:
        return (True, "")  # Can't determine scope without network info

    try:
        network = ipaddress.ip_network(network_cidr, strict=False)
        ip_obj = ipaddress.ip_address(ip)

        # Check if same IP version
        if isinstance(ip_obj, ipaddress.IPv4Address) != isinstance(
            network.network_address, ipaddress.IPv4Address
        ):
            # Different IP versions - IPv6 on IPv4 network or vice versa
            # This is normal for dual-stack, don't warn
            return (True, "")

        if ip_obj in network:
            return (True, "")
        else:
            return (
                False,
                f"IP {ip} not reachable from {network_cidr} (requires routing)",
            )
    except (ValueError, TypeError) as e:
        logger.debug(f"Error checking IP scope for {ip}: {e}")
        return (True, "")  # Error checking, assume in scope
