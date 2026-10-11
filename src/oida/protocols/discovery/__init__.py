"""
Unified Network Discovery Protocol

Combines multiple discovery protocols for comprehensive network scanning:

Passive Mode (--passive, default):
- LLDP: Listen for Link Layer Discovery Protocol frames
- mDNS: Browse for advertised services (Bonjour/Avahi)
- SSDP: Listen for UPnP announcements
- DCP: Listen for PROFINET device broadcasts
- CDP: Listen for Cisco Discovery Protocol frames
- STP: Listen for Spanning Tree Protocol BPDUs
- ARP: Passive ARP traffic monitoring
- IPv6: Passive IPv6 traffic monitoring (RA, NA, NS, DAD)

Active Mode (--active):
- ARP: Scan subnet for live hosts
- DCP: Send PROFINET identify requests
- SSDP: Send M-SEARCH discovery requests
- DNS-SD: Active service enumeration
- WS-Discovery: ONVIF cameras, printers, Windows devices
- LLMNR: Windows local name resolution
- KNX: Building automation discovery
- BACnet: Building automation discovery
- EtherNet/IP: Industrial protocol discovery
- CODESYS: PLC discovery
- ADS/TwinCAT: Beckhoff PLC discovery
- NetBIOS: Windows name service discovery
- Moxa: Serial device server discovery
- Lantronix: Serial device server discovery
- IPv6: Multicast ping (ff02::1, ff02::2)
- DHCP: Passive client monitoring and active server discovery
- FINS/Omron: UDP broadcast discovery for Omron PLCs

Usage:
    oida discovery eth0                    # Passive only (default)
    oida discovery eth0 --active           # Passive + Active
    oida discovery eth0 --active --no-passive  # Active only

Package layout:
    cli_runner.py     dispatched class ``discovery`` and DiscoveryScanner
    proto_args.py     CLI flags
    registry.py       scanner registry (_SCANNER_CONFIGS), task categories
    model.py          DiscoveredDevice and device classification
    netutil.py        interface / IP / IPv6 / MAC / socket helpers
    listener_base.py  PassiveListenerBase
    active/           one module per active probe (protocol or vendor)
    passive/          one module per passive listener (protocol)
    codecs/           wire helpers shared by a protocol's active and passive halves
    core.py           deprecated re-export shim for model.py + netutil.py
"""

import warnings

# scapy's import chain (scapy.layers.tls) emits cryptography's FFDH
# CryptographyDeprecationWarning on every fresh interpreter with
# cryptography >= 48. Dependency noise the user cannot act on; same
# pattern as knx/__init__.py suppressing xknx warnings. Process-global
# on purpose: scanner modules import scapy.all directly inside
# functions, bypassing lazy_import's scoped filter.
warnings.filterwarnings("ignore", message=".*deprecated and support will be removed.*")

# Lazy import mapping: attribute name -> (module, name).
# Defers every scanner/listener import (scapy, zeroconf, ...) until first access.
_LAZY_IMPORTS = {
    # CLI runner (dispatched class) and the DiscoveryScanner it wraps
    "DiscoveryScanner": (".cli_runner", "DiscoveryScanner"),
    "discovery": (".cli_runner", "discovery"),
    # Active probes (active/)
    "ARPScanner": (".active.arp", "ARPScanner"),
    "DHCPServerScanner": (".active.dhcp", "DHCPServerScanner"),
    "DHCPv6ServerScanner": (".active.dhcpv6", "DHCPv6ServerScanner"),
    "DNSSDScanner": (".active.dnssd", "DNSSDScanner"),
    "ADSScanner": (".active.ics_ads", "ADSScanner"),
    "BACnetScanner": (".active.ics_bacnet", "BACnetScanner"),
    "CODESYSScanner": (".active.ics_codesys", "CODESYSScanner"),
    "EtherNetIPScanner": (".active.ics_enip", "EtherNetIPScanner"),
    "FINSScanner": (".active.ics_fins", "FINSScanner"),
    "KNXScanner": (".active.ics_knx", "KNXScanner"),
    "IPv6Scanner": (".active.ipv6_ndp", "IPv6Scanner"),
    "LantronixScanner": (".active.lantronix", "LantronixScanner"),
    "LLMNRScanner": (".active.llmnr", "LLMNRScanner"),
    "MDNSScanner": (".active.mdns", "MDNSScanner"),
    "MoxaScanner": (".active.moxa", "MoxaScanner"),
    "NetBIOSScanner": (".active.netbios", "NetBIOSScanner"),
    "NetManageScanner": (".active.netmanage", "NetManageScanner"),
    "discover_netmanage": (".active.netmanage", "discover_netmanage"),
    "BJNPScanner": (".active.services.bjnp", "BJNPScanner"),
    "DB2Scanner": (".active.services.db2", "DB2Scanner"),
    "HIDScanner": (".active.services.hid", "HIDScanner"),
    "JenkinsScanner": (".active.services.jenkins", "JenkinsScanner"),
    "MSSQLBrowserScanner": (".active.services.mssql_browser", "MSSQLBrowserScanner"),
    "PCAnywhereScanner": (".active.services.pcanywhere", "PCAnywhereScanner"),
    "SonicWallScanner": (".active.services.sonicwall", "SonicWallScanner"),
    "SybaseScanner": (".active.services.sybase", "SybaseScanner"),
    "XDMCPScanner": (".active.services.xdmcp", "XDMCPScanner"),
    "SSDPScanner": (".active.ssdp", "SSDPScanner"),
    "WSDiscoveryScanner": (".active.wsdiscovery", "WSDiscoveryScanner"),
    # Passive listeners (passive/)
    "ARPPassiveListener": (".passive.arp", "ARPPassiveListener"),
    "CDPPassiveListener": (".passive.cdp", "CDPPassiveListener"),
    "DHCPPassiveListener": (".passive.dhcp", "DHCPPassiveListener"),
    "DHCPv6PassiveListener": (".passive.dhcpv6", "DHCPv6PassiveListener"),
    "EthernetPassiveListener": (".passive.ethernet", "EthernetPassiveListener"),
    "FINSPassiveListener": (".passive.fins", "FINSPassiveListener"),
    "HSRPPassiveListener": (".passive.hsrp", "HSRPPassiveListener"),
    "IGMPPassiveListener": (".passive.igmp", "IGMPPassiveListener"),
    "IPv6PassiveListener": (".passive.ipv6_ndp", "IPv6PassiveListener"),
    "NetBIOSPassiveListener": (".passive.netbios", "NetBIOSPassiveListener"),
    "NetManagePassiveListener": (".passive.netmanage", "NetManagePassiveListener"),
    "STPPassiveListener": (".passive.stp", "STPPassiveListener"),
    # Shared wire codecs (codecs/)
    "NetManageDevice": (".codecs.netmanage", "NetManageDevice"),
    "NetManageHeader": (".codecs.netmanage", "NetManageHeader"),
    "decode_netmanage_packet": (".codecs.netmanage", "decode_netmanage_packet"),
    # Passive traffic statistics: moved to the pcap module (its only user),
    # still exported here
    "PassiveStatistics": ("oida.protocols.pcap.stats", "PassiveStatistics"),
}

# Core utilities - loaded eagerly as they're lightweight and commonly used
from oida.protocols.discovery.model import (
    DiscoveredDevice,
    classify_device_type,
    MDNS_SERVICE_TYPES,
    SSDP_DEVICE_TYPES,
    WSD_DEVICE_TYPES,
)
from oida.protocols.discovery.netutil import (
    InterfaceCapabilities,
    check_interface_capabilities,
    compute_network_cidr,
    get_interface_ipv6,
    get_interface_network,
    lookup_mac_vendor,
    mac_to_eui64,
    normalize_ipv6,
    IPV6_ALL_NODES,
    IPV6_ALL_ROUTERS,
    SSDP_MULTICAST_ADDR,
    SSDP_MX,
    SSDP_PORT,
)


def __getattr__(name: str):
    """Lazy import handler for deferred module loading.

    This is called when an attribute is not found in the module.
    It checks the _LAZY_IMPORTS mapping and imports on demand.
    """
    if name in _LAZY_IMPORTS:
        module_path, attr_name = _LAZY_IMPORTS[name]
        import importlib

        module = importlib.import_module(module_path, __name__)
        value = getattr(module, attr_name)
        # Cache in module globals for future access
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    """List all available attributes including lazy imports."""
    return list(globals().keys()) + list(_LAZY_IMPORTS.keys())


__all__ = [
    # Core
    "DiscoveredDevice",
    "InterfaceCapabilities",
    "check_interface_capabilities",
    "compute_network_cidr",
    "lookup_mac_vendor",
    "get_interface_network",
    "get_interface_ipv6",
    "mac_to_eui64",
    "normalize_ipv6",
    "classify_device_type",
    # Constants
    "MDNS_SERVICE_TYPES",
    "SSDP_MULTICAST_ADDR",
    "SSDP_PORT",
    "SSDP_MX",
    "SSDP_DEVICE_TYPES",
    "WSD_DEVICE_TYPES",
    "IPV6_ALL_NODES",
    "IPV6_ALL_ROUTERS",
    # ARP
    "ARPScanner",
    "ARPPassiveListener",
    "EthernetPassiveListener",
    # DHCP
    "DHCPPassiveListener",
    "DHCPServerScanner",
    # FINS/Omron
    "FINSScanner",
    "FINSPassiveListener",
    # HSRP (v1 and v2)
    "HSRPPassiveListener",
    # IGMP
    "IGMPPassiveListener",
    # DHCPv6
    "DHCPv6PassiveListener",
    "DHCPv6ServerScanner",
    # mDNS/DNS-SD
    "MDNSScanner",
    "DNSSDScanner",
    # SSDP/WS-Discovery
    "SSDPScanner",
    "WSDiscoveryScanner",
    # Network protocols
    "LLMNRScanner",
    "CDPPassiveListener",
    "NetBIOSScanner",
    "NetBIOSPassiveListener",
    "STPPassiveListener",
    # ICS protocols
    "KNXScanner",
    "BACnetScanner",
    "EtherNetIPScanner",
    "CODESYSScanner",
    "ADSScanner",
    # Vendor-specific
    "MoxaScanner",
    "LantronixScanner",
    # IT infrastructure
    "HIDScanner",
    "MSSQLBrowserScanner",
    "BJNPScanner",
    "SonicWallScanner",
    "DB2Scanner",
    "SybaseScanner",
    "XDMCPScanner",
    "JenkinsScanner",
    "PCAnywhereScanner",
    # IPv6
    "IPv6Scanner",
    "IPv6PassiveListener",
    # Main scanner
    "DiscoveryScanner",
    "discovery",
    # NetManage (Schneider Electric)
    "NetManageScanner",
    "NetManagePassiveListener",
    "NetManageDevice",
    "NetManageHeader",
    "decode_netmanage_packet",
    "discover_netmanage",
]
