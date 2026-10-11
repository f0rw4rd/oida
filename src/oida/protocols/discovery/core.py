"""Deprecated: compatibility re-exports for ``oida.protocols.discovery.core``.

core.py was split into:

- ``oida.protocols.discovery.model``: DiscoveredDevice, OutOfScopeWarning,
  classify_device_type, build_device_description and the mDNS/SSDP/WSD
  device-type tables.
- ``oida.protocols.discovery.netutil``: interface, IP/IPv6/MAC and socket
  helpers, lookup_mac_vendor, InterfaceCapabilities and the multicast
  address constants.

Import from those modules instead. This shim only re-exports the names so
out-of-tree code that imports ``oida.protocols.discovery.core`` keeps
working; nothing inside oida imports it. Patching a name here does not
affect the code that uses it: patch it in the module that looks it up.
"""

from oida.protocols.discovery.model import (  # noqa: F401 - re-exported
    _MERGE_SPECIAL_FIELDS,
    MDNS_SERVICE_TYPES,
    SSDP_DEVICE_TYPES,
    WSD_DEVICE_TYPES,
    DiscoveredDevice,
    OutOfScopeWarning,
    build_device_description,
    classify_device_type,
)
from oida.protocols.discovery.netutil import (  # noqa: F401 - re-exported
    _IfaceInfoAdapter,
    _netifaces,
    IPV6_ALL_NODES,
    IPV6_ALL_ROUTERS,
    SSDP_MULTICAST_ADDR,
    SSDP_MX,
    SSDP_PORT,
    InterfaceCapabilities,
    bind_socket_to_interface,
    check_interface_capabilities,
    check_ip_in_network_scope,
    compute_network_cidr,
    create_udp_socket,
    eui64_to_mac,
    get_all_broadcast_addresses,
    get_interface_ip,
    get_interface_ips,
    get_interface_ipv6,
    get_interface_network,
    get_interface_networks,
    hex_dump,
    is_interface_up,
    is_valid_discovered_ip,
    is_valid_mac,
    lookup_mac_vendor,
    mac_to_eui64,
    normalize_ipv6,
    normalize_mac,
    validate_interface,
    validate_subnet,
    validate_timeout,
)
