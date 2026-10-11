"""
mDNS (Multicast DNS) passive listener.

mDNS is used for local service discovery (Bonjour/Avahi/DNS-SD).

mDNS uses:
- Multicast: 224.0.0.251 (IPv4) / ff02::fb (IPv6)
- UDP port: 5353
- DNS message format

Useful for discovering:
- Service types (_http._tcp, _mqtt._tcp, _opcua-tcp._tcp, etc.)
- Hostnames and IP addresses
- TXT record metadata
- SRV records (port, target)
- Device types via service advertisements

Uses PyShark (tshark wrapper) for mDNS packet dissection.

PyShark mDNS/DNS field reference:
mDNS packets are dissected as "mdns" or "dns" layer:
- dns.qry.name: Query name
- dns.qry.type: Query type (1=A, 28=AAAA, 12=PTR, 33=SRV, 16=TXT)
- dns.resp.name: Response name
- dns.resp.type: Response type
- dns.a: IPv4 address (A record)
- dns.aaaa: IPv6 address (AAAA record)
- dns.ptr.domain_name: PTR record target
- dns.srv.name: SRV record name
- dns.srv.port: SRV port
- dns.srv.target: SRV target hostname
- dns.txt: TXT record data
"""

from datetime import datetime
from typing import Any, Dict, List, Set

from oida.pcap.pyshark_base import ProtocolInteraction, PySharkListenerBase
from oida.protocols.discovery.netutil import is_valid_discovered_ip, lookup_mac_vendor

# mDNS constants
MDNS_PORT = 5353


class MDNSPassiveListener(PySharkListenerBase):
    """Passive mDNS traffic listener using PyShark.

    Listens for mDNS multicast traffic to discover:
    - Service types and instances
    - Hostnames and IP addresses
    - Service metadata (TXT records)
    - Service locations (SRV records)

    Usage:
        # Live capture
        listener = MDNSPassiveListener(interface="eth0", timeout=30)
        devices = listener.scan()

        # Testing - feed packets directly
        listener = MDNSPassiveListener(interface="eth0")
        listener.feed_packet(mock_mdns_packet)
    """

    PROTOCOL_NAME = "mdns"
    DISPLAY_FILTER = "mdns"
    REQUIRED_LAYERS = ("mdns",)
    PROTOCOL_COLUMNS = (
        "type",
        "name",
        "answer",
        "detail",
    )

    def __init__(
        self,
        interface: str,
        timeout: int = 30,
        nxc_logger=None,
    ):
        super().__init__(interface, timeout, nxc_logger)
        self.services: Dict[str, Dict] = {}  # service_name -> info
        self._seen_records: Set[str] = set()  # dedup key for records

    def get_field(self, layer, field_name: str, default: Any = None) -> Any:
        """Get field from layer, handling mDNS EK-mode quirks.

        In EK mode, tshark outputs mDNS fields with a ``dns_dns_`` prefix
        (e.g. ``dns_dns_qry_name``) rather than the ``dns_`` prefix used in
        XML mode.  PyShark's EkLayer lacks type mappings for the ``mdns``
        protocol, so normal attribute access raises FieldNotFound.  This
        override falls back to reading ``_fields_dict`` directly when the
        standard path returns *default*.
        """
        val = super().get_field(layer, field_name, default)
        if val is not default:
            return val

        # EK fallback: try _fields_dict with dns_ prefix for mdns layers.
        fields_dict = getattr(layer, "_fields_dict", None)
        if fields_dict is None:
            return default

        # The caller passes e.g. "dns_qry_name"; EK dict key is "dns_dns_qry_name".
        ek_key = f"dns_{field_name}"
        raw = fields_dict.get(ek_key)
        if raw is None:
            return default

        # Flatten single-element lists to match XML-mode behaviour.
        if isinstance(raw, list):
            if len(raw) == 1:
                return str(raw[0])
            return ",".join(str(v) for v in raw)
        if isinstance(raw, bool):
            return str(raw)
        if isinstance(raw, (int, float)):
            return str(raw)
        return raw

    def should_process_packet(self, packet) -> bool:
        """Check if packet is mDNS traffic."""
        if hasattr(packet, "mdns"):
            return True
        # Fall back: DNS on port 5353
        if hasattr(packet, "dns") and hasattr(packet, "udp"):
            try:
                src_port = int(packet.udp.srcport)
                dst_port = int(packet.udp.dstport)
                if src_port == MDNS_PORT or dst_port == MDNS_PORT:
                    return True
            except (ValueError, AttributeError) as e:
                self.logger.debug(f"Failed to get src_port: {e}")
        return False

    def _format_protocol_columns(self, ix: ProtocolInteraction) -> List[Any]:
        """Format mDNS protocol-specific columns."""
        d = ix.details
        record_type = str(d.get("record_type", "") or "?")
        name = str(d.get("name", "") or "?")
        answer = str(d.get("data", "") or "-")
        # Build detail from extra metadata (port, TTL, TXT data, etc.)
        detail_parts = []
        ttl = d.get("ttl", "")
        if ttl:
            detail_parts.append(f"TTL={ttl}")
        detail = str("; ".join(detail_parts)) if detail_parts else "-"
        return [
            str(record_type),
            str(name),
            str(answer),
            str(detail),
        ]

    def process_packet(self, packet) -> None:
        """Process captured mDNS packet using PyShark."""
        # Get IP info
        src_ip, dst_ip = self.get_ip_info(packet)
        if not src_ip:
            return

        flow_id = self.get_flow_id(packet)
        src_port, dst_port = self.get_port_info(packet)
        src_mac, _ = self.get_mac_info(packet)

        # Get the DNS/mDNS layer
        dns_layer = None
        if hasattr(packet, "mdns"):
            dns_layer = packet.mdns
        elif hasattr(packet, "dns"):
            dns_layer = packet.dns

        if dns_layer is None:
            return

        before = len(self.interactions)

        # Process answer records (responses contain the interesting data)
        self._process_answers(dns_layer, src_ip, dst_ip, src_mac, flow_id, src_port, dst_port)

        # Track queries to identify active devices
        self._process_queries(dns_layer, src_ip, dst_ip, src_mac, flow_id, src_port, dst_port)

        # Fallback: ensure every mDNS packet produces at least one interaction
        # (previous answers/queries may all have been deduped)
        if len(self.interactions) == before:
            now = datetime.now().isoformat()
            resp_name = str(self.get_field(dns_layer, "dns_resp_name", "") or "")
            qry_name = str(self.get_field(dns_layer, "dns_qry_name", "") or "")
            name = resp_name.rstrip(".") or qry_name.rstrip(".") or "?"
            self._record_interaction(
                now,
                src_ip,
                dst_ip,
                "response" if resp_name else "request",
                "mDNS Packet",
                {
                    "record_type": "repeat",
                    "name": name,
                    "data": "",
                    "ttl": "",
                },
                f"mDNS {name}",
                flow_id=flow_id,
                src_port=src_port,
                dst_port=dst_port,
            )

    def _field_list(self, layer, field_name: str) -> List[str]:
        """Return a multi-value field as a list, one element per record.

        ``get_field`` comma-joins EK lists, which turned a response carrying
        PTR, TXT, SRV, AAAA and A records into one device name such as
        ``_raop._tcp.local,9F1D...@Kueche._raop._tcp.local,jw-pi01.local``.
        Covers the EK ``dns_dns_`` key prefix like ``get_field`` does.
        """
        values = self.get_field_values(layer, field_name, None)
        if values is None:
            fields_dict = getattr(layer, "_fields_dict", None) or {}
            raw = fields_dict.get(f"dns_{field_name}")
            if raw is None:
                return []
            values = [str(v) for v in raw] if isinstance(raw, list) else [str(raw)]
        return [str(v).rstrip(".") for v in values if str(v) != ""]

    @staticmethod
    def _is_host_name(name: str) -> bool:
        """True for an owner name that can carry A/AAAA records (not a service)."""
        lowered = name.lower()
        return bool(
            name
            and name != "<Root>"
            and "._" not in name
            and not name.startswith("_")
            and not lowered.endswith(".arpa")
        )

    def _addr_owner_names(self, names: List[str], count: int) -> List[str]:
        """Owner host name for each of ``count`` address records.

        tshark's ``dns.resp.name`` list is not index-aligned with ``dns.a``
        (SRV records have no ``dns.resp.name``), so the owner is the distinct
        host name in the response. With several hosts and as many records
        they pair in order; otherwise the name stays unknown rather than
        guessed.
        """
        hosts: List[str] = []
        for name in names:
            if self._is_host_name(name) and name not in hosts:
                hosts.append(name)
        if len(hosts) == 1:
            return hosts * count
        if hosts and len(hosts) == count:
            return hosts
        if hosts:
            self.logger.debug(
                f"mDNS: {count} address records for hosts {hosts}; owner left unknown"
            )
        return [""] * count

    @staticmethod
    def _ptr_owner_name(target: str, names: List[str], reverse: List[str]) -> str:
        """Owner name (service type or reverse zone) of one PTR record."""
        for name in names:
            if target.endswith("." + name):
                return name
        if target.startswith("_"):
            for name in names:
                if name.startswith("_services._dns-sd."):
                    return name
        if reverse:
            return reverse.pop(0)
        return ""

    def _process_answers(
        self,
        dns_layer,
        src_ip: str,
        dst_ip: str,
        src_mac: str,
        flow_id: str,
        src_port: int = 0,
        dst_port: int = 0,
    ) -> None:
        """Process DNS answer records from mDNS response, one record at a time.

        PyShark mDNS layer uses ``dns_*`` attribute names (dots become underscores).
        E.g. ``dns.a`` -> ``dns_a``, ``dns.resp.name`` -> ``dns_resp_name``.
        """
        names = self._field_list(dns_layer, "dns_resp_name")
        resp_ttl = str(self.get_field(dns_layer, "dns_resp_ttl", "") or "")

        # A / AAAA records
        for field_name, rtype in (("dns_a", "A"), ("dns_aaaa", "AAAA")):
            addrs = self._field_list(dns_layer, field_name)
            for ip_addr, hostname in zip(addrs, self._addr_owner_names(names, len(addrs))):
                dedup_key = f"{rtype}:{hostname}:{ip_addr}"
                if dedup_key in self._seen_records:
                    continue
                self._seen_records.add(dedup_key)
                self._record_interaction(
                    datetime.now().isoformat(),
                    src_ip,
                    dst_ip,
                    "response",
                    f"mDNS {rtype} Record",
                    {
                        "record_type": rtype,
                        "name": hostname,
                        "data": ip_addr,
                        "ttl": resp_ttl,
                    },
                    f"mDNS {rtype} {hostname} -> {ip_addr}",
                    flow_id=flow_id,
                    src_port=src_port,
                    dst_port=dst_port,
                )
                self._create_device_from_record(ip_addr, hostname, src_mac, rtype)

        # PTR records (service pointers and reverse lookups)
        reverse: List[str] = []
        for name in names:
            if name.lower().endswith(".arpa") and name not in reverse:
                reverse.append(name)
        for ptr_target in self._field_list(dns_layer, "dns_ptr_domain_name"):
            service_type = self._ptr_owner_name(ptr_target, names, reverse)
            dedup_key = f"PTR:{service_type}:{ptr_target}"
            if dedup_key in self._seen_records:
                continue
            self._seen_records.add(dedup_key)
            self._record_interaction(
                datetime.now().isoformat(),
                src_ip,
                dst_ip,
                "response",
                "mDNS PTR Record",
                {
                    "record_type": "PTR",
                    "name": service_type,
                    "data": ptr_target,
                    "ttl": resp_ttl,
                },
                f"mDNS PTR {service_type} -> {ptr_target}",
                flow_id=flow_id,
                src_port=src_port,
                dst_port=dst_port,
            )
            self.services[ptr_target] = {
                "type": service_type,
                "name": ptr_target,
                "src_ip": src_ip,
            }

        # SRV records (service location). The owner name is split into
        # instance/service/proto/name fields, one element per SRV record.
        srv_ports = self._field_list(dns_layer, "dns_srv_port")
        srv_targets = self._field_list(dns_layer, "dns_srv_target")
        srv_parts = [
            self._field_list(dns_layer, f)
            for f in ("dns_srv_instance", "dns_srv_service", "dns_srv_proto", "dns_srv_name")
        ]
        for i, port_str in enumerate(srv_ports):
            srv_target = srv_targets[i] if i < len(srv_targets) else ""
            service_name = ".".join(p[i] for p in srv_parts if i < len(p) and p[i])
            dedup_key = f"SRV:{service_name}:{srv_target}:{port_str}"
            if dedup_key in self._seen_records:
                continue
            self._seen_records.add(dedup_key)
            self._record_interaction(
                datetime.now().isoformat(),
                src_ip,
                dst_ip,
                "response",
                "mDNS SRV Record",
                {
                    "record_type": "SRV",
                    "name": service_name,
                    "data": f"{srv_target}:{port_str}",
                    "ttl": resp_ttl,
                },
                f"mDNS SRV {service_name} -> {srv_target}:{port_str}",
                flow_id=flow_id,
                src_port=src_port,
                dst_port=dst_port,
            )
            if service_name in self.services:
                self.services[service_name]["target"] = srv_target
                self.services[service_name]["port"] = port_str

        # TXT records (service properties). tshark lists every TXT string of
        # every record flat, so the strings stay together; the owner is the
        # service instance when the response names exactly one.
        txt_data = self.get_field(dns_layer, "dns_txt", None)
        if txt_data is not None:
            instances = []
            for name in names:
                if "._" in name and not name.startswith("_") and name not in instances:
                    instances.append(name)
            service_name = instances[0] if len(instances) == 1 else ""
            txt_str = str(txt_data)
            dedup_key = f"TXT:{service_name}:{txt_str}"
            if dedup_key not in self._seen_records:
                self._seen_records.add(dedup_key)
                self._record_interaction(
                    datetime.now().isoformat(),
                    src_ip,
                    dst_ip,
                    "response",
                    "mDNS TXT Record",
                    {
                        "record_type": "TXT",
                        "name": service_name,
                        "data": txt_str,
                        "ttl": resp_ttl,
                    },
                    f"mDNS TXT {service_name} {txt_str}",
                    flow_id=flow_id,
                    src_port=src_port,
                    dst_port=dst_port,
                )
                if service_name in self.services:
                    self.services[service_name]["txt"] = txt_str

    def _process_queries(
        self,
        dns_layer,
        src_ip: str,
        dst_ip: str,
        src_mac: str,
        flow_id: str,
        src_port: int = 0,
        dst_port: int = 0,
    ) -> None:
        """Process DNS query records from mDNS query."""
        qry_name = self.get_field(dns_layer, "dns_qry_name", None)
        if qry_name is None:
            return

        qry_type = str(self.get_field(dns_layer, "dns_qry_type", "") or "")
        query_name = str(qry_name).rstrip(".")

        now = datetime.now().isoformat()
        self._record_interaction(
            now,
            src_ip,
            dst_ip,
            "request",
            "mDNS Query",
            {
                "record_type": f"Query ({qry_type})",
                "name": query_name,
                "data": "",
                "ttl": "",
            },
            f"mDNS Query {query_name}",
            flow_id=flow_id,
            src_port=src_port,
            dst_port=dst_port,
        )

        # Track querier as a device
        if is_valid_discovered_ip(src_ip):
            device_key = src_mac if src_mac else f"mdns:{src_ip}"
            vendor = lookup_mac_vendor(src_mac) if src_mac else ""
            device, is_new = self._ensure_device(
                device_key,
                src_ip,
                mac=src_mac if src_mac else "",
                manufacturer=vendor if vendor and vendor != "Unknown" else "",
            )
            if is_new:
                device.mdns_data = {
                    "querier": True,
                    "protocol": "mDNS/UDP",
                }

    def _create_device_from_record(
        self,
        ip_addr: str,
        hostname: str,
        src_mac: str,
        record_type: str,
    ) -> None:
        """Create a discovered device from an address record."""
        if not is_valid_discovered_ip(ip_addr):
            return

        device_key = src_mac if src_mac else f"mdns:{ip_addr}"
        vendor = lookup_mac_vendor(src_mac) if src_mac else ""
        device, is_new = self._ensure_device(
            device_key,
            ip_addr,
            mac=src_mac if src_mac else "",
            name=hostname,
            manufacturer=vendor if vendor and vendor != "Unknown" else "",
        )
        if is_new:
            device.mdns_data = {
                "hostname": hostname,
                "services": [],
                "protocol": "mDNS/UDP",
                "record_type": record_type,
            }
            self.logger.debug(f"mDNS: {ip_addr} -> {hostname}")
