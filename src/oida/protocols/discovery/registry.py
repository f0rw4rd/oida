"""Discovery scanner registry.

_SCANNER_CONFIGS maps each registry name to the scanner class, its
constructor-args builder, its per-task timeout cap and its category.
get_task_category() buckets a scan task by that category; PASSIVE and
ACTIVE list the registry names by whether the scanner sends packets.
"""

from oida.protocols.discovery.active.arp import ARPScanner
from oida.protocols.discovery.active.artnet import ArtNetScanner
from oida.protocols.discovery.active.crestron import CrestronCIPScanner
from oida.protocols.discovery.active.dahua import DahuaDHDiscoverScanner
from oida.protocols.discovery.active.dhcp import DHCPServerScanner
from oida.protocols.discovery.active.dhcpv6 import DHCPv6ServerScanner
from oida.protocols.discovery.active.digi_addp import ADDPScanner
from oida.protocols.discovery.active.dnssd import DNSSDScanner
from oida.protocols.discovery.active.hikvision_sadp import HikvisionSADPScanner
from oida.protocols.discovery.active.ics_ads import ADSScanner
from oida.protocols.discovery.active.ics_bacnet import BACnetScanner
from oida.protocols.discovery.active.ics_codesys import CODESYSScanner
from oida.protocols.discovery.active.ics_enip import EtherNetIPScanner
from oida.protocols.discovery.active.ics_fins import FINSScanner
from oida.protocols.discovery.active.ics_knx import KNXScanner
from oida.protocols.discovery.active.igmp_query import IGMPQueryScanner
from oida.protocols.discovery.active.ipv6_ndp import IPv6Scanner
from oida.protocols.discovery.active.lantronix import LantronixScanner
from oida.protocols.discovery.active.llmnr import LLMNRScanner
from oida.protocols.discovery.active.mdns import MDNSScanner
from oida.protocols.discovery.active.mikrotik_mndp import MNDPScanner
from oida.protocols.discovery.active.moxa import MoxaScanner
from oida.protocols.discovery.active.netbios import NetBIOSScanner
from oida.protocols.discovery.active.netmanage import NetManageScanner
from oida.protocols.discovery.active.services.bjnp import BJNPScanner
from oida.protocols.discovery.active.services.db2 import DB2Scanner
from oida.protocols.discovery.active.services.hid import HIDScanner
from oida.protocols.discovery.active.services.ipmi import IPMIScanner
from oida.protocols.discovery.active.services.jenkins import JenkinsScanner
from oida.protocols.discovery.active.services.mssql_browser import MSSQLBrowserScanner
from oida.protocols.discovery.active.services.pcanywhere import PCAnywhereScanner
from oida.protocols.discovery.active.services.slp import SLPScanner
from oida.protocols.discovery.active.services.sonicwall import SonicWallScanner
from oida.protocols.discovery.active.services.sybase import SybaseScanner
from oida.protocols.discovery.active.services.xdmcp import XDMCPScanner
from oida.protocols.discovery.active.sma_speedwire import SMASpeedwireScanner
from oida.protocols.discovery.active.ssdp import SSDPScanner
from oida.protocols.discovery.active.ubiquiti import UbiquitiScanner
from oida.protocols.discovery.active.wsdiscovery import WSDiscoveryScanner
from oida.protocols.discovery.passive.arp import ARPPassiveListener
from oida.protocols.discovery.passive.cdp import CDPPassiveListener
from oida.protocols.discovery.passive.dhcp import DHCPPassiveListener
from oida.protocols.discovery.passive.dhcpv6 import DHCPv6PassiveListener
from oida.protocols.discovery.passive.eigrp import EIGRPPassiveListener
from oida.protocols.discovery.passive.ethernet import EthernetPassiveListener
from oida.protocols.discovery.passive.file_carving import FileCarvingListener
from oida.protocols.discovery.passive.fins import FINSPassiveListener
from oida.protocols.discovery.passive.hsrp import HSRPPassiveListener
from oida.protocols.discovery.passive.igmp import IGMPPassiveListener
from oida.protocols.discovery.passive.ipv6_ndp import IPv6PassiveListener
from oida.protocols.discovery.passive.lldp import LLDPPassiveListener, LLDPScanner
from oida.protocols.discovery.passive.mdns import MDNSPassiveListener
from oida.protocols.discovery.passive.netbios import NetBIOSPassiveListener
from oida.protocols.discovery.passive.netmanage import NetManagePassiveListener
from oida.protocols.discovery.passive.ntp import NTPPassiveListener
from oida.protocols.discovery.passive.ospf import OSPFPassiveListener
from oida.protocols.discovery.passive.pim import PIMPassiveListener
from oida.protocols.discovery.passive.rip import RIPPassiveListener
from oida.protocols.discovery.passive.ssdp import SSDPPassiveListener
from oida.protocols.discovery.passive.stp import STPPassiveListener
from oida.protocols.discovery.passive.vrrp import VRRPPassiveListener


# Scanner registry for factory pattern - reduces code duplication
# Each entry: (ScannerClass, args_builder, timeout_limit, category)
# args_builder is a lambda that takes (self) and returns constructor args tuple
# category: "passive" (listeners), "broadcast" (active probes), "ics" (ICS-specific)
_SCANNER_CONFIGS = {
    # Passive listeners - don't send packets, just listen
    "arp-passive": (
        ARPPassiveListener,
        lambda s: (s.interface, s.timeout, s.logger),
        None,
        "passive",
    ),
    "ethernet-passive": (
        EthernetPassiveListener,
        lambda s: (s.interface, s.timeout, s.logger),
        None,
        "passive",
    ),
    "ssdp-listen": (SSDPScanner, lambda s: (s.interface, s.timeout, False), None, "passive"),
    "dcp-listen": (
        SSDPScanner,
        lambda s: (s.interface, s.timeout, False),
        None,
        "passive",
    ),  # Placeholder
    "cdp": (CDPPassiveListener, lambda s: (s.interface, s.timeout), 60, "passive"),
    "stp": (STPPassiveListener, lambda s: (s.interface, s.timeout), 30, "passive"),
    "ipv6-passive": (IPv6PassiveListener, lambda s: (s.interface, s.timeout), None, "passive"),
    "dhcp-passive": (DHCPPassiveListener, lambda s: (s.interface, s.timeout), None, "passive"),
    "fins-passive": (FINSPassiveListener, lambda s: (s.interface, s.timeout), None, "passive"),
    "hsrp-passive": (HSRPPassiveListener, lambda s: (s.interface, s.timeout), None, "passive"),
    "igmp-passive": (IGMPPassiveListener, lambda s: (s.interface, s.timeout), None, "passive"),
    "dhcpv6-passive": (DHCPv6PassiveListener, lambda s: (s.interface, s.timeout), None, "passive"),
    # Scapy-based file carving
    "file-carving": (
        FileCarvingListener,
        lambda s: (s.interface, s.timeout, s.logger),
        None,
        "passive",
    ),
    # Additional Scapy-based passive listeners
    "lldp-passive": (LLDPPassiveListener, lambda s: (s.interface, s.timeout), None, "passive"),
    "mdns-passive": (MDNSPassiveListener, lambda s: (s.interface, s.timeout), None, "passive"),
    "netbios-passive": (
        NetBIOSPassiveListener,
        lambda s: (s.interface, s.timeout),
        None,
        "passive",
    ),
    "netmanage-passive": (
        NetManagePassiveListener,
        lambda s: (s.interface, s.timeout, s.logger),
        None,
        "passive",
    ),
    "ntp-passive": (NTPPassiveListener, lambda s: (s.interface, s.timeout), None, "passive"),
    "vrrp-passive": (VRRPPassiveListener, lambda s: (s.interface, s.timeout), None, "passive"),
    # Routing protocol passive listeners
    "ospf-passive": (OSPFPassiveListener, lambda s: (s.interface, s.timeout), None, "passive"),
    "eigrp-passive": (EIGRPPassiveListener, lambda s: (s.interface, s.timeout), None, "passive"),
    "rip-passive": (RIPPassiveListener, lambda s: (s.interface, s.timeout), None, "passive"),
    "pim-passive": (PIMPassiveListener, lambda s: (s.interface, s.timeout), None, "passive"),
    "ssdp-passive": (SSDPPassiveListener, lambda s: (s.interface, s.timeout), None, "passive"),
    # Broadcast/active probes - send discovery packets
    "arp": (ARPScanner, lambda s: (s.interface, s.subnet, s.arp_timeout), None, "broadcast"),
    "mdns": (MDNSScanner, lambda s: (s.interface, s.timeout, s.logger), None, "broadcast"),
    "ssdp-search": (
        SSDPScanner,
        lambda s: (s.interface, s.timeout, True, s.logger),
        10,
        "broadcast",
    ),
    "dns-sd": (DNSSDScanner, lambda s: (s.interface, s.timeout, s.logger), 15, "broadcast"),
    "ws-discovery": (WSDiscoveryScanner, lambda s: (s.interface, s.timeout), 15, "broadcast"),
    "llmnr": (LLMNRScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "broadcast"),
    "netbios": (NetBIOSScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "broadcast"),
    "dhcp-servers": (DHCPServerScanner, lambda s: (s.interface, 5.0, s.logger), 10, "broadcast"),
    "dhcpv6-servers": (DHCPv6ServerScanner, lambda s: (s.interface, 5.0), 10, "broadcast"),
    # Additional active scanners
    "lldp": (
        LLDPScanner,
        lambda s: ({"interface": s.interface, "timeout": s.timeout},),
        10,
        "broadcast",
    ),
    "igmp-query": (IGMPQueryScanner, lambda s: (s.interface, s.timeout), 10, "broadcast"),
    "netmanage": (NetManageScanner, lambda s: (s.interface, s.timeout), 10, "broadcast"),
    # ICS-specific protocols
    "knx": (KNXScanner, lambda s: (s.interface, s.timeout), 10, "ics"),
    "bacnet": (BACnetScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "ics"),
    "ethernetip": (EtherNetIPScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "ics"),
    "codesys": (CODESYSScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "ics"),
    "ads": (ADSScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "ics"),
    "moxa": (MoxaScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "ics"),
    "lantronix": (LantronixScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "ics"),
    "ipv6-ping": (IPv6Scanner, lambda s: (s.interface, s.timeout), 10, "ics"),
    "fins": (FINSScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "ics"),
    # Camera / surveillance multicast probes
    "sadp": (HikvisionSADPScanner, lambda s: (s.interface, s.timeout), 10, "broadcast"),
    "dahua": (DahuaDHDiscoverScanner, lambda s: (s.interface, s.timeout), 10, "broadcast"),
    # Energy / solar multicast probes
    "sma": (SMASpeedwireScanner, lambda s: (s.interface, s.timeout), 10, "broadcast"),
    # AV / lighting-control broadcast probes
    "crestron": (
        CrestronCIPScanner,
        lambda s: (s.interface, s.subnet, s.timeout),
        10,
        "broadcast",
    ),
    "artnet": (ArtNetScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "broadcast"),
    # BMC / network-equipment broadcast probes
    "ipmi": (IPMIScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "broadcast"),
    "ubiquiti": (UbiquitiScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "broadcast"),
    "mndp": (MNDPScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "broadcast"),
    "addp": (ADDPScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "broadcast"),
    "slp": (SLPScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "broadcast"),
    # IT infrastructure broadcast probes
    "hid": (HIDScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "broadcast"),
    "mssql": (MSSQLBrowserScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "broadcast"),
    "bjnp": (BJNPScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "broadcast"),
    "sonicwall": (SonicWallScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "broadcast"),
    "db2": (DB2Scanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "broadcast"),
    "sybase": (SybaseScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "broadcast"),
    "xdmcp": (XDMCPScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "broadcast"),
    "jenkins": (JenkinsScanner, lambda s: (s.interface, s.subnet, s.timeout), 10, "broadcast"),
    "pcanywhere": (
        PCAnywhereScanner,
        lambda s: (s.interface, s.subnet, s.timeout),
        10,
        "broadcast",
    ),
}


# Listen-only scanners (category "passive"): never send a packet.
PASSIVE = (
    "arp-passive",
    "ethernet-passive",
    "ssdp-listen",
    "dcp-listen",
    "cdp",
    "stp",
    "ipv6-passive",
    "dhcp-passive",
    "fins-passive",
    "hsrp-passive",
    "igmp-passive",
    "dhcpv6-passive",
    "file-carving",
    "lldp-passive",
    "mdns-passive",
    "netbios-passive",
    "netmanage-passive",
    "ntp-passive",
    "vrrp-passive",
    "ospf-passive",
    "eigrp-passive",
    "rip-passive",
    "pim-passive",
    "ssdp-passive",
)

# Scanners that send probes (categories "broadcast" and "ics").
ACTIVE = (
    "arp",
    "mdns",
    "ssdp-search",
    "dns-sd",
    "ws-discovery",
    "llmnr",
    "netbios",
    "dhcp-servers",
    "dhcpv6-servers",
    "lldp",
    "igmp-query",
    "netmanage",
    "knx",
    "bacnet",
    "ethernetip",
    "codesys",
    "ads",
    "moxa",
    "lantronix",
    "ipv6-ping",
    "fins",
    "sadp",
    "dahua",
    "sma",
    "crestron",
    "artnet",
    "ipmi",
    "ubiquiti",
    "mndp",
    "addp",
    "slp",
    "hid",
    "mssql",
    "bjnp",
    "sonicwall",
    "db2",
    "sybase",
    "xdmcp",
    "jenkins",
    "pcanywhere",
)


def get_task_category(task_name: str) -> str:
    """Get category from registry, handling special cases"""
    # Handle special task names that map to registry entries
    name_map = {"dcp-identify": "dcp-listen"}
    lookup_name = name_map.get(task_name, task_name)
    config = _SCANNER_CONFIGS.get(lookup_name)
    if config and len(config) >= 4:
        return config[3]
    # Default: passive for listeners, broadcast otherwise
    # Include known passive protocols that don't have "-passive" or "-listen" in name
    passive_protos = ("passive", "listen", "lldp", "cdp", "stp")
    return "passive" if any(p in task_name for p in passive_protos) else "broadcast"
