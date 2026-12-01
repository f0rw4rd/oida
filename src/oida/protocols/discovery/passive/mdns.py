"""Passive mDNS traffic listener (MDNSPassiveListener, scapy-based)."""

import threading
import time
from datetime import datetime
from typing import Dict, Iterator

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import validate_interface, validate_timeout
from oida.utils.ics_logger import get_module_logger
from oida.utils.lazy_import import lazy_import
from oida.protocols.discovery.codecs.mdns import MDNS_PORT


_scapy_all = lazy_import("scapy.all", "discovery")

logger = get_module_logger(__name__)


class MDNSPassiveListener:
    """Passive mDNS traffic listener using scapy.

    Captures mDNS multicast traffic without requiring zeroconf library.
    Parses DNS response packets to extract service announcements.

    mDNS uses:
    - Multicast 224.0.0.251:5353 (IPv4)
    - Multicast ff02::fb:5353 (IPv6)

    Supports:
    - Live capture via AsyncSniffer
    - Direct packet feeding for testing
    """

    PROTOCOL_NAME = "mdns-passive"
    BPF_FILTER = f"udp port {MDNS_PORT}"

    def __init__(
        self,
        interface: str,
        timeout: int = 30,
    ):
        self.interface = validate_interface(interface)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self.services: Dict[str, Dict] = {}  # service name -> info
        self._lock = threading.Lock()

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Run discovery via live capture."""
        return self._live_capture()

    def _live_capture(self) -> Dict[str, DiscoveredDevice]:
        """Capture mDNS from live interface."""
        if not _scapy_all.is_available:
            logger.debug("mDNS: scapy not available")
            return {}
        scapy = _scapy_all()
        AsyncSniffer, conf = scapy.AsyncSniffer, scapy.conf

        conf.verb = 0
        logger.debug(f"mDNS: Listening on {self.interface} for {self.timeout}s")

        sniffer = AsyncSniffer(
            iface=self.interface,
            filter=self.BPF_FILTER,
            prn=self._safe_process_packet,
            store=False,
        )

        sniffer.start()
        time.sleep(self.timeout)
        sniffer.stop()

        logger.debug(f"mDNS: {len(self.discovered_devices)} devices, {len(self.services)} services")
        return self.discovered_devices

    def _safe_process_packet(self, packet) -> None:
        """Wrapper with error handling."""
        try:
            from scapy.all import UDP, IP, IPv6

            if UDP in packet:
                sport = packet[UDP].sport
                dport = packet[UDP].dport
                if sport == MDNS_PORT or dport == MDNS_PORT:
                    if IP in packet or IPv6 in packet:
                        self._process_packet(packet)
        except Exception as e:
            logger.debug(f"mDNS packet error: {e}")

    def feed_packet(self, packet) -> None:
        """Feed a single packet for testing."""
        self._safe_process_packet(packet)

    def feed_packets(self, packets: Iterator) -> Dict[str, DiscoveredDevice]:
        """Feed multiple packets and return discovered devices."""
        for pkt in packets:
            self._safe_process_packet(pkt)
        return self.discovered_devices

    def _process_packet(self, packet) -> None:
        """Process captured mDNS packet."""
        try:
            from scapy.all import IP, IPv6, DNS, Ether

            # Get source IP
            if IP in packet:
                src_ip = packet[IP].src
            elif IPv6 in packet:
                src_ip = packet[IPv6].src
            else:
                return

            # Extract MAC from Ethernet layer if available
            src_mac = ""
            if Ether in packet:
                src_mac = packet[Ether].src

            if DNS not in packet:
                return

            dns = packet[DNS]

            # Process DNS answers (responses contain device/service info)
            if dns.ancount > 0:
                self._process_dns_answers(dns, src_ip, src_mac)

            # Also track queries to identify active devices
            if dns.qdcount > 0:
                self._track_querier(dns, src_ip, src_mac)

        except Exception as e:
            logger.debug(f"mDNS parse error: {e}")

    def _process_dns_answers(self, dns, src_ip: str, src_mac: str = "") -> None:
        """Process DNS answer records."""
        try:
            from scapy.all import DNSRR

            for i in range(dns.ancount):
                try:
                    rr = dns.an[i]
                    if not isinstance(rr, DNSRR):
                        continue

                    rrname = rr.rrname.decode() if isinstance(rr.rrname, bytes) else str(rr.rrname)
                    rrtype = rr.type

                    # PTR record - service pointer
                    if rrtype == 12:  # PTR
                        rdata = rr.rdata.decode() if isinstance(rr.rdata, bytes) else str(rr.rdata)
                        self._handle_ptr_record(rrname, rdata, src_ip)

                    # A record - IPv4 address
                    elif rrtype == 1:  # A
                        ip_addr = rr.rdata
                        self._handle_a_record(rrname, ip_addr, src_ip, src_mac)

                    # AAAA record - IPv6 address
                    elif rrtype == 28:  # AAAA
                        ip_addr = rr.rdata
                        self._handle_aaaa_record(rrname, ip_addr, src_ip, src_mac)

                    # SRV record - service location
                    elif rrtype == 33:  # SRV
                        self._handle_srv_record(rrname, rr, src_ip)

                    # TXT record - service properties
                    elif rrtype == 16:  # TXT
                        self._handle_txt_record(rrname, rr, src_ip)

                except Exception as e:
                    logger.debug(f"mDNS: RR parse error: {e}")
                    continue

        except Exception as e:
            logger.debug(f"mDNS: answer processing error: {e}")

    def _handle_ptr_record(self, rrname: str, rdata: str, src_ip: str) -> None:
        """Handle PTR record (service pointer)."""
        with self._lock:
            service_key = rdata.rstrip(".")
            if service_key not in self.services:
                self.services[service_key] = {
                    "type": rrname.rstrip("."),
                    "name": service_key,
                    "src_ip": src_ip,
                }

    def _handle_a_record(self, rrname: str, ip_addr: str, src_ip: str, src_mac: str = "") -> None:
        """Handle A record (IPv4 address)."""
        hostname = rrname.rstrip(".")

        with self._lock:
            # Use MAC as key if available, otherwise fall back to IP
            device_key = src_mac if src_mac else f"mdns:{ip_addr}"
            if device_key not in self.discovered_devices:
                device = DiscoveredDevice(
                    mac_address=src_mac,
                    ip_addresses=[ip_addr],
                    name=hostname,
                    manufacturer="",
                    model="",
                    device_type="",
                    discovered_by=["mdns-passive"],
                    first_seen=datetime.now().isoformat(),
                    last_seen=datetime.now().isoformat(),
                )
                device.mdns_data = {
                    "hostname": hostname,
                    "services": [],
                    "protocol": "mDNS/UDP",
                }
                self.discovered_devices[device_key] = device
                logger.debug(f"mDNS: {ip_addr} -> {hostname}")
            else:
                self._fill_existing(self.discovered_devices[device_key], hostname, ip_addr)

    def _fill_existing(self, device, hostname: str, ip_addr: str) -> None:
        """Complete a device created earlier (e.g. by _track_querier) from an A/AAAA record.

        Caller holds ``self._lock``. A non-empty name is never overwritten.
        """
        if hostname and not device.name:
            device.name = hostname
        if ip_addr and ip_addr not in device.ip_addresses:
            device.ip_addresses.append(ip_addr)
        data = getattr(device, "mdns_data", None)
        if not isinstance(data, dict):
            data = {"services": [], "protocol": "mDNS/UDP"}
            device.mdns_data = data
        if hostname and not data.get("hostname"):
            data["hostname"] = hostname
        device.last_seen = datetime.now().isoformat()

    def _handle_aaaa_record(
        self, rrname: str, ip_addr: str, src_ip: str, src_mac: str = ""
    ) -> None:
        """Handle AAAA record (IPv6 address)."""
        hostname = rrname.rstrip(".")

        with self._lock:
            # Use MAC as key if available, otherwise fall back to IP
            device_key = src_mac if src_mac else f"mdns:{ip_addr}"
            if device_key not in self.discovered_devices:
                device = DiscoveredDevice(
                    mac_address=src_mac,
                    ip_addresses=[ip_addr],
                    name=hostname,
                    manufacturer="",
                    model="",
                    device_type="",
                    discovered_by=["mdns-passive"],
                    first_seen=datetime.now().isoformat(),
                    last_seen=datetime.now().isoformat(),
                )
                device.mdns_data = {
                    "hostname": hostname,
                    "services": [],
                    "protocol": "mDNS/UDP",
                    "ipv6": True,
                }
                self.discovered_devices[device_key] = device
            else:
                self._fill_existing(self.discovered_devices[device_key], hostname, ip_addr)

    def _handle_srv_record(self, rrname: str, rr, src_ip: str) -> None:
        """Handle SRV record (service location)."""
        service_name = rrname.rstrip(".")
        try:
            # SRV rdata: priority, weight, port, target
            target = rr.target.decode() if isinstance(rr.target, bytes) else str(rr.target)
            port = rr.port

            with self._lock:
                if service_name in self.services:
                    self.services[service_name]["target"] = target.rstrip(".")
                    self.services[service_name]["port"] = port
        except Exception as e:
            logger.debug(f"mDNS: SRV parse error: {e}")

    def _handle_txt_record(self, rrname: str, rr, src_ip: str) -> None:
        """Handle TXT record (service properties)."""
        service_name = rrname.rstrip(".")
        try:
            # TXT rdata is list of strings
            txt_data = []
            if hasattr(rr, "rdata"):
                rdata = rr.rdata
                if isinstance(rdata, (list, tuple)):
                    txt_data = [d.decode() if isinstance(d, bytes) else str(d) for d in rdata]
                elif isinstance(rdata, bytes):
                    txt_data = [rdata.decode(errors="ignore")]

            with self._lock:
                if service_name in self.services:
                    self.services[service_name]["txt"] = txt_data
        except Exception as e:
            logger.debug(f"mDNS: TXT parse error: {e}")

    def _track_querier(self, dns, src_ip: str, src_mac: str = "") -> None:
        """Track device that sent mDNS query."""
        # Track the source as an active device
        with self._lock:
            # Use MAC as key if available, otherwise fall back to IP
            device_key = src_mac if src_mac else f"mdns:{src_ip}"
            if device_key not in self.discovered_devices:
                device = DiscoveredDevice(
                    mac_address=src_mac,
                    ip_addresses=[src_ip],
                    name="",
                    manufacturer="",
                    model="",
                    device_type="",
                    discovered_by=["mdns-passive"],
                    first_seen=datetime.now().isoformat(),
                    last_seen=datetime.now().isoformat(),
                )
                device.mdns_data = {
                    "querier": True,
                    "protocol": "mDNS/UDP",
                }
                self.discovered_devices[device_key] = device
