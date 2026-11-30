"""
PyShark-based passive listener base class.

Uses PyShark (tshark wrapper) for live packet capture and dissection.
Provides access to Wireshark's 500+ protocol dissectors for cleaner
field extraction compared to manual scapy parsing.

Example:
    class TLSListener(PySharkListenerBase):
        PROTOCOL_NAME = "tls"
        DISPLAY_FILTER = "tls.handshake"

        def process_packet(self, packet) -> None:
            if hasattr(packet, 'tls'):
                sni = getattr(packet.tls, 'handshake_extensions_server_name', None)
                # ...
"""

import threading
import time
from abc import ABC, abstractmethod
from collections import Counter
from dataclasses import dataclass, field as dataclass_field
from datetime import datetime
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple, TYPE_CHECKING

if TYPE_CHECKING:
    from oida.protocols.discovery.model import DiscoveredDevice

from oida.utils.ics_logger import get_module_logger

logger = get_module_logger(__name__)


@dataclass
class ProtocolInteraction:
    """A single observed protocol interaction."""

    timestamp: str
    src_ip: str
    dst_ip: str
    direction: str  # "request" or "response"
    operation: str  # human-readable
    details: Dict[str, Any] = dataclass_field(default_factory=dict)
    summary: str = ""
    flow_id: str = ""  # Transport-agnostic flow identifier
    src_port: int = 0
    dst_port: int = 0
    protocol: str = ""  # auto-set by _record_interaction
    stream_id: str = ""  # tcp.stream / udp.stream index from tshark

    @property
    def dir(self) -> str:
        """Short direction label for display: req / res."""
        return "req" if self.direction == "request" else "res"


@dataclass
class DirectionResult:
    """Resolved client/server roles and request/response direction for a packet.

    Produced by :meth:`PySharkListenerBase.resolve_direction`.  ``confidence``
    records *how* the direction was determined so callers (and output) can tell
    an authoritative protocol signal from a heuristic guess:

    - ``"native"``    -- protocol's own request/response field (most reliable,
                          port-independent)
    - ``"port"``      -- one endpoint is on a known server port (canonical
                          default or a user ``--decode-as`` / OVERRIDE_PREFS map)
    - ``"heuristic"`` -- first-seen-in-flow / lower-port fallback (least
                          reliable; ``inferred`` is True)
    - ``"unknown"``   -- nothing distinguished the endpoints
    """

    is_request: bool
    client_ip: str
    server_ip: str
    client_port: int = 0
    server_port: int = 0
    confidence: str = "unknown"
    inferred: bool = False

    @property
    def direction(self) -> str:
        """``"request"`` / ``"response"`` label for ``_record_interaction``."""
        return "request" if self.is_request else "response"


class PySharkListenerBase(ABC):
    """Abstract base class for PyShark-based passive listeners.

    Provides common infrastructure for:
    - Live packet capture via pyshark.LiveCapture
    - Direct packet feeding for testing
    - Thread-safe device storage
    - Interaction tracking (protocol operations timeline)
    - Device creation helpers

    Subclasses must:
    - Set PROTOCOL_NAME class attribute (e.g. "modbus", "ftp")
    - Set DISPLAY_FILTER class attribute (Wireshark filter syntax)
    - Implement process_packet() method

    Usage:
        listener = MyListener(interface="eth0", timeout=30)
        devices = listener.scan()
    """

    # Class-level configuration - subclasses must override
    PROTOCOL_NAME: str = ""  # e.g., "tls", "modbus", "ftp"
    DISPLAY_FILTER: str = ""  # Wireshark display filter
    REQUIRED_LAYERS: Tuple[str, ...] = ()  # PyShark layer names; packet must have at least one

    # Interaction table columns.  Subclasses define only protocol-specific
    # columns; the common prefix (Dir, Src, Dst) is prepended automatically.
    PROTOCOL_COLUMNS: Tuple[str, ...] = ()  # subclass defines these

    # Direction detection (see resolve_direction()).  SERVER_PORTS lists the
    # canonical TCP/UDP port(s) the protocol's server listens on; it seeds the
    # port-heuristic tier and is *unioned* with user --decode-as / OVERRIDE_PREFS
    # overrides at runtime via configure_ports().  DISSECTOR_NAMES lists the
    # tshark dissector name(s) used to match --decode-as entries to this
    # listener (defaults to PROTOCOL_NAME when empty).
    SERVER_PORTS: Tuple[int, ...] = ()
    DISSECTOR_NAMES: Tuple[str, ...] = ()
    # Operations the pcap summary leaves out of its per-operation ranking:
    # envelopes that only carry another operation the listener also records
    # (ENIP SendUnitData/SendRRData around a CIP service) and link
    # bookkeeping (IEC 104 S-frame ACKs, TESTFR keepalives). They still count
    # toward the totals, and show when they are all a protocol has.
    SUMMARY_SKIP_OPERATIONS: frozenset = frozenset()

    def __init__(
        self,
        interface: str,
        timeout: int = 30,
        nxc_logger: Optional[Any] = None,
    ):
        from oida.protocols.discovery.netutil import validate_interface, validate_timeout

        self.interface = validate_interface(interface)
        self.timeout = validate_timeout(timeout)
        self.nxc_logger = nxc_logger
        self.logger = nxc_logger or get_module_logger(
            f"oida.pcap.{self.PROTOCOL_NAME}" if self.PROTOCOL_NAME else __name__
        )
        self.discovered_devices: Dict[str, "DiscoveredDevice"] = {}
        self._lock = threading.Lock()
        self._capture = None

        # Interaction tracking
        self.interactions: List["ProtocolInteraction"] = []

        # Direction detection state.  _known_server_ports starts from the
        # class-level canonical SERVER_PORTS and is extended at runtime by
        # configure_ports() with user --decode-as / OVERRIDE_PREFS overrides.
        # _flow_initiator maps a flow key -> the src_ip of the first packet
        # seen in that flow, used by the first-seen direction heuristic.
        self._known_server_ports: Set[int] = set(self.SERVER_PORTS)
        self._flow_initiator: Dict[str, str] = {}

    def scan(self) -> Dict[str, "DiscoveredDevice"]:
        """Run live discovery scan."""
        return self._live_capture()

    def _check_pyshark(self) -> None:
        """Check pyshark availability."""
        try:
            import pyshark  # noqa: F401
        except ImportError:
            raise ImportError(
                f"{self.PROTOCOL_NAME} requires pyshark: pip install oida-ics[pcap]\n"
                "Also requires tshark (Wireshark CLI) to be installed."
            )

    def _live_capture(self) -> Dict[str, "DiscoveredDevice"]:
        """Capture packets from live interface using PyShark."""
        self._check_pyshark()
        import pyshark

        self.logger.debug(
            f"{self.PROTOCOL_NAME}: Listening on {self.interface} for {self.timeout}s "
            f"(filter: {self.DISPLAY_FILTER or 'none'})"
        )

        try:
            capture_args = {
                "interface": self.interface,
                # Bound the capture inside tshark itself with an autostop
                # duration.  Without this, sniff_continuously() blocks in
                # tshark waiting for the next matching packet, so on a quiet
                # interface (or a DISPLAY_FILTER that matches no traffic) the
                # generator never yields and the wall-clock check below never
                # runs -- the listener would hang well past self.timeout.
                # tshark exits on its own after the duration, ending the
                # generator even when zero packets arrive.
                "custom_parameters": ["-a", f"duration:{int(self.timeout)}"],
            }
            if self.DISPLAY_FILTER:
                capture_args["display_filter"] = self.DISPLAY_FILTER

            self._capture = pyshark.LiveCapture(**capture_args)

            start_time = time.time()
            for packet in self._capture.sniff_continuously():
                self._safe_process_packet(packet)
                # Secondary guard: stop as soon as we have run for the
                # requested duration even if tshark's autostop has not yet
                # fired (e.g. a burst of buffered packets after the deadline).
                if time.time() - start_time >= self.timeout:
                    break

        except Exception as e:
            self.logger.debug(f"{self.PROTOCOL_NAME} capture error: {e}")
        finally:
            if self._capture:
                self._capture.close()
                self._capture = None

        self.logger.debug(
            f"{self.PROTOCOL_NAME}: {len(self.discovered_devices)} devices discovered"
        )
        return self.discovered_devices

    def _safe_process_packet(self, packet) -> bool:
        """Wrapper with error handling for packet processing."""
        try:
            if self.should_process_packet(packet):
                self.process_packet(packet)
                return True
            return False
        except Exception as e:
            self.logger.debug(f"{self.PROTOCOL_NAME} packet parse error: {e}")
            return False

    def should_process_packet(self, packet) -> bool:
        """Check if packet should be processed.

        When REQUIRED_LAYERS is set, the packet must contain at least one of
        the listed PyShark layers.  Subclasses may override for extra checks
        but should call ``super().should_process_packet(packet)`` first.
        """
        if self.REQUIRED_LAYERS:
            return any(hasattr(packet, layer) for layer in self.REQUIRED_LAYERS)
        return True

    @abstractmethod
    def process_packet(self, packet) -> None:
        """Process a single packet. Subclasses must implement."""

    # -------------------------------------------------------------------------
    # Interaction tracking
    # -------------------------------------------------------------------------

    def _record_interaction(
        self,
        timestamp: str,
        src_ip: str,
        dst_ip: str,
        direction: str,
        operation: str,
        details: Dict[str, Any],
        summary: str,
        flow_id: str = "",
        *,
        src_port: int = 0,
        dst_port: int = 0,
        stream_id: str = "",
    ) -> None:
        """Record a protocol interaction."""
        self.interactions.append(
            ProtocolInteraction(
                timestamp=timestamp,
                src_ip=src_ip,
                dst_ip=dst_ip,
                direction=direction,
                operation=operation,
                details=details,
                summary=summary,
                flow_id=flow_id,
                src_port=src_port,
                dst_port=dst_port,
                protocol=self.PROTOCOL_NAME.upper(),
                stream_id=stream_id,
            )
        )

    def get_interactions_summary(self) -> Dict[str, Any]:
        """Return a condensed view of all recorded interactions."""
        ops: Counter = Counter()
        targets: Set[Tuple[str, str]] = set()

        for interaction in self.interactions:
            ops[interaction.operation] += 1
            target_obj = ""
            for key in (
                "unit_id",
                "db_number",
                "ioa",
                "memory_area",
                "object_id",
                "variable",
                "point",
                "path",
            ):
                val = interaction.details.get(key)
                if val is not None:
                    target_obj = f"{key}={val}"
                    break
            targets.add((interaction.dst_ip, target_obj))

        return {
            "total_interactions": len(self.interactions),
            "operations": dict(ops),
            "unique_targets": [{"ip": ip, "object": obj} for ip, obj in sorted(targets)],
            "timeline": [i.summary for i in self.interactions],
        }

    # -------------------------------------------------------------------------
    # PyShark field access helpers
    # -------------------------------------------------------------------------

    @staticmethod
    def _pdu_layers(layer) -> List[Any]:
        """One layer per protocol PDU in the frame.

        Several PDUs in one frame or TCP segment (MQTT control packets,
        openSAFETY messages, PostgreSQL messages, C37.118 frames) turn the EK
        layer's ``_fields_dict`` into a list with one dict per PDU, and
        get_field() comma-joins every value ("3,14"), which parses as no
        message at all. Split them into one synthetic EK layer each; a
        single-PDU or non-EK layer comes back as-is.
        """
        try:
            fd = object.__getattribute__(layer, "_fields_dict")
        except AttributeError:
            return [layer]
        if not isinstance(fd, list):
            return [layer]
        from pyshark.packet.layers.ek_layer import EkLayer as _EkLayer

        layers = [_EkLayer(layer._layer_name, d) for d in fd if isinstance(d, dict)]
        return layers or [layer]

    @staticmethod
    def _resolve_value(val, default=None):
        """Unwrap EkMultiField values from pyshark EK mode.

        In EK mode, fields with subfields (e.g. ip.src) return EkMultiField
        objects instead of plain strings.  This extracts the .value attribute.
        """
        if val is None:
            return default
        if hasattr(val, "value") and hasattr(val, "_containing_layer"):
            return val.value if val.value is not None else default
        return val

    def get_field(self, layer, field_name: str, default: Any = None) -> Any:
        """Safely get field from PyShark layer.

        Normalises EK-mode typed values (int, bytes, list) back to strings
        so existing listeners work identically in both XML and EK modes.
        """
        try:
            val = getattr(layer, field_name, default)
            val = self._resolve_value(val, default)
            if val is None or val is default:
                return val
            # EK mode casts fields to native types; normalize back to str.
            if isinstance(val, bytes):
                return val.hex(":")
            if isinstance(val, bool):
                return str(val)
            if isinstance(val, (int, float)):
                return str(val)
            if isinstance(val, list):
                # Mirror the scalar branch: bytes elements must be hex, not a
                # Python ``b'...'`` repr (which str() would produce and which
                # corrupts e.g. Kerberos cipher blobs).
                parts = []
                for v in val:
                    v = self._resolve_value(v, "")
                    parts.append(v.hex(":") if isinstance(v, bytes) else str(v))
                return ",".join(parts)
            return val
        except Exception as e:
            self.logger.debug(f"PyShark: layer value resolution failed: {e}")
            return default

    def get_field_values(self, layer, field_name: str, default: Any = None) -> Any:
        """Safely get a field from a PyShark layer as a LIST of strings.

        Companion to get_field(): where get_field() comma-joins a
        multi-value field into one scalar (fine for display, lossy for
        record-by-record mapping - see the DNS hostname-mappings bug,
        GH issue #62), this returns the split elements. A scalar value
        comes back as a one-element list. Name fields whose elements
        still contain commas (CNAME chains appear as one comma-joined
        value per answer record in pyshark) are split on commas too, so
        callers get one element per record.
        """
        try:
            val = getattr(layer, field_name, default)
            val = self._resolve_value(val, default)
            if val is None or val is default:
                return default
            if isinstance(val, bytes):
                return [val.hex(":")]
            if isinstance(val, bool):
                return [str(val)]
            if isinstance(val, (int, float)):
                return [str(val)]
            if isinstance(val, list):
                parts = []
                for v in val:
                    v = self._resolve_value(v, "")
                    parts.append(v.hex(":") if isinstance(v, bytes) else str(v))
                return parts
            # Scalar string. pyshark multi-value scalars are comma-joined;
            # split them so each record is its own element.
            return [part for part in str(val).split(",") if part != ""]
        except Exception as e:
            self.logger.debug(f"PyShark: layer value resolution failed: {e}")
            return default

    def get_field_any(self, layer, *field_names: str, default: Any = None) -> Any:
        """Return the first present field among several candidate names.

        Bridges XML-mode dotted names and EK-mode short/underscore names
        (e.g. ``"tds.7login_username"`` vs ``"7login_username"``) without
        forcing every caller to chain ``get_field(...) or get_field(...)``.
        A field counts as present when its value is neither ``None`` nor the
        empty string, matching the short-circuit behaviour of ``or``.
        """
        for name in field_names:
            val = self.get_field(layer, name, None)
            if val is not None and val != "":
                return val
        return default

    def get_all_fields(self, layer) -> Dict[str, str]:
        """Get all fields from PyShark layer as dict."""
        try:
            if hasattr(layer, "_all_fields"):
                return dict(layer._all_fields)
            # EK mode: use all_field_names property
            if hasattr(layer, "all_field_names"):
                result = {}
                # EK mode returns short names (e.g. "simple"); prefix with
                # layer name so keys match the XML-mode convention
                # (e.g. "ldap.simple") that all listeners expect.
                prefix = ""
                layer_name = getattr(layer, "layer_name", "")
                if layer_name:
                    prefix = f"{layer_name}."
                for name in layer.all_field_names:
                    key = f"{prefix}{name}"
                    val = layer.get_field(name)
                    resolved = self._resolve_value(val, "")
                    if resolved is None:
                        result[key] = ""
                    elif isinstance(resolved, list):
                        parts = [str(self._resolve_value(v, "")) for v in resolved]
                        result[key] = ",".join(parts)
                    elif isinstance(resolved, bytes):
                        result[key] = resolved.hex(":")
                    elif isinstance(resolved, (int, float, bool)):
                        result[key] = str(resolved)
                    else:
                        result[key] = str(resolved)
                return result
            return {}
        except Exception as e:
            self.logger.debug(f"Operation failed: {e}")
            return {}

    def get_ip_info(self, packet) -> tuple:
        """Extract (src_ip, dst_ip) from packet.

        Falls back to a raw ``_fields_dict`` lookup when pyshark's EK layer
        access fails or returns None - happens on packets that encapsulate
        another IPv6 header (e.g. PIM Register, GRE-in-IPv6) where
        ``_fields_dict`` becomes a list instead of a single dict and
        ``EkLayer.__getattr__`` raises AttributeError mid-iteration.
        """
        for name in ("ip", "ipv6"):
            if not hasattr(packet, name):
                continue
            layer = getattr(packet, name)
            src = ""
            dst = ""
            try:
                src = str(self._resolve_value(layer.src, "") or "")
                dst = str(self._resolve_value(layer.dst, "") or "")
            except Exception as e:
                self.logger.debug(f"get_ip_info {name}.src/.dst access failed: {e}")
            if src or dst:
                return src, dst
            raw_src, raw_dst = self._extract_ip_from_raw(layer, name)
            if raw_src or raw_dst:
                return raw_src, raw_dst
        return "", ""

    @staticmethod
    def _extract_ip_from_raw(layer, layer_name: str) -> tuple:
        """Read src/dst from a layer's raw ``_fields_dict``.

        Pyshark's ``EkLayer._fields_dict`` is normally ``{field: value}`` but
        becomes ``[{...}, {...}]`` for encapsulated headers (each sub-dict is
        one IP header in nesting order). For our purposes the OUTER header
        is the actual sender/receiver of the protocol message we care about.
        """
        try:
            fd = object.__getattribute__(layer, "_fields_dict")
        except AttributeError:
            return "", ""
        # Normalise list-form to a single dict (use the first / outermost).
        if isinstance(fd, list):
            fd = fd[0] if fd else {}
        if not isinstance(fd, dict):
            return "", ""
        # tshark EK key format: "<layer>_<layer>_src" / "<layer>_<layer>_dst".
        prefix = f"{layer_name}_{layer_name}_"
        src = fd.get(f"{prefix}src", "") or ""
        dst = fd.get(f"{prefix}dst", "") or ""
        if isinstance(src, list):
            src = src[0] if src else ""
        if isinstance(dst, list):
            dst = dst[0] if dst else ""
        return str(src), str(dst)

    def get_port_info(self, packet) -> tuple:
        """Extract (src_port, dst_port) from packet.

        For ICMP error packets that quote the original TCP/UDP header,
        falls back to extracting embedded ports from the ICMP layer's
        internal fields dict (EK mode).
        """
        try:
            if hasattr(packet, "tcp"):
                return int(packet.tcp.srcport), int(packet.tcp.dstport)
            elif hasattr(packet, "udp"):
                return int(packet.udp.srcport), int(packet.udp.dstport)
            elif hasattr(packet, "icmp"):
                try:
                    fd = object.__getattribute__(packet.icmp, "_fields_dict")
                    if isinstance(fd, dict):
                        for proto in ("tcp", "udp"):
                            proto_dict = fd.get(proto)
                            if isinstance(proto_dict, dict):
                                src = int(proto_dict.get(f"{proto}_{proto}_srcport", 0))
                                dst = int(proto_dict.get(f"{proto}_{proto}_dstport", 0))
                                if src or dst:
                                    return src, dst
                except (AttributeError, TypeError, ValueError):
                    pass
        except Exception as e:
            self.logger.debug("get_port_info failed: %s", e)
        return 0, 0

    def get_mac_info(self, packet) -> tuple:
        """Extract (src_mac, dst_mac) from packet, normalized to lowercase colon-separated.

        Falls back to ARCNET node IDs when no eth layer is present (BACnet/ARCNET
        traffic encapsulates directly over the ARCNET datalink - each node has an
        8-bit address, formatted as "AR:NN" so callers can distinguish it from
        a real MAC).
        """
        try:
            if hasattr(packet, "eth"):
                from oida.protocols.discovery.netutil import normalize_mac

                raw_src = str(self._resolve_value(packet.eth.src, ""))
                raw_dst = str(self._resolve_value(packet.eth.dst, ""))
                return (
                    normalize_mac(raw_src) if raw_src else "",
                    normalize_mac(raw_dst) if raw_dst else "",
                )
            if hasattr(packet, "arcnet"):
                arc = packet.arcnet
                src = self._arcnet_node(self._resolve_value(getattr(arc, "src", None), None))
                dst = self._arcnet_node(self._resolve_value(getattr(arc, "dst", None), None))
                if not src and not dst:
                    # Attribute access failed (encapsulated/list layer); read raw.
                    try:
                        fd = object.__getattribute__(arc, "_fields_dict")
                    except AttributeError:
                        fd = None
                    if isinstance(fd, dict):
                        raw_src = fd.get("arcnet_arcnet_src", "")
                        raw_dst = fd.get("arcnet_arcnet_dst", "")
                        if isinstance(raw_src, list):
                            raw_src = raw_src[0] if raw_src else ""
                        if isinstance(raw_dst, list):
                            raw_dst = raw_dst[0] if raw_dst else ""
                        src = self._arcnet_node(raw_src)
                        dst = self._arcnet_node(raw_dst)
                return src, dst
        except Exception as e:
            self.logger.debug(f"get_mac_info failed: {e}")
        return "", ""

    @staticmethod
    def _arcnet_node(raw: Any) -> str:
        """Format an ARCNET 8-bit node id as ``AR:NN``.

        tshark exposes ``arcnet.src``/``arcnet.dst`` as a hex string
        (``"0xc0"``) in raw ``_fields_dict`` but as a plain int when accessed
        as an EK attribute.  ``str(x).isdigit()`` rejected the ``0x`` form and
        silently dropped every ARCNET-framed BACnet packet.  Accept int, plain
        decimal, and ``0x``-prefixed hex.
        """
        if raw is None or raw == "":
            return ""
        try:
            if isinstance(raw, int):
                node = raw
            else:
                s = str(raw).strip()
                node = int(s, 16) if s.lower().startswith("0x") else int(s, 0)
        except (ValueError, TypeError):
            return ""
        return f"AR:{node:02x}"

    # -------------------------------------------------------------------------
    # Value parsing helpers (shared across listeners)
    # -------------------------------------------------------------------------

    @staticmethod
    def _parse_int(raw: Any, default: Any = 0, base: int = 10) -> Any:
        """Parse a PyShark field value to int, handling hex strings.

        Args:
            raw: Field value from PyShark (str, int, None, etc.)
            default: Value to return on failure (0, None, etc.)
            base: Forced base for parsing (10 or 16). Hex ``0x`` prefix
                  is always auto-detected regardless of *base*.
        """
        if raw is None:
            return default
        try:
            s = str(raw).strip()
            if s.startswith(("0x", "0X")):
                return int(s, 16)
            if base == 16:
                return int(s, 16)
            try:
                return int(s)
            except ValueError:
                # Bare hex without 0x prefix (e.g. "0A", "FF")
                return int(s, 16)
        except (ValueError, TypeError) as e:
            logger.debug(f"PyShark: int parse of field value failed: {e}")
            return default

    @staticmethod
    def _format_float(val: Any) -> str:
        """Format a float value for clean display (strip trailing zeros)."""
        try:
            fv = float(str(val))
            if fv == int(fv) and abs(fv) < 1e10:
                return str(int(fv))
            return f"{fv:g}"
        except (ValueError, TypeError):
            return str(val)

    @staticmethod
    def _parse_bool(raw: Any) -> bool:
        """Parse a PyShark field value as boolean."""
        if raw is None:
            return False
        return str(raw) in ("True", "1", "true")

    # -------------------------------------------------------------------------
    # Mail auth helpers (shared by SMTP, IMAP, POP3)
    # -------------------------------------------------------------------------

    @staticmethod
    def _decode_auth_plain(b64_creds: str) -> Tuple[str, str]:
        """Decode AUTH PLAIN Base64 credentials.

        RFC 4616 format: [authzid]\\x00authcid\\x00passwd; the username is
        the authcid, never the authzid. Returns (username, password). Returns ("", "") on failure.
        """
        import base64

        try:
            cleaned = str(b64_creds).strip()
            if not cleaned:
                return ("", "")
            decoded = base64.b64decode(cleaned)
            parts = decoded.split(b"\x00")
            if len(parts) >= 3:
                authzid = parts[0].decode("utf-8", errors="ignore")
                authcid = parts[1].decode("utf-8", errors="ignore")
                passwd = parts[2].decode("utf-8", errors="ignore")
                # RFC 4616 section 2: the login name is the authcid; the
                # optional authzid is only the identity to act as. A blob with
                # an empty authcid (``user NUL NUL pass``, seen in the wild)
                # has no other name to report, so fall back to the authzid.
                return (authcid or authzid, passwd)
            elif len(parts) == 2:
                a = parts[0].decode("utf-8", errors="ignore")
                b = parts[1].decode("utf-8", errors="ignore")
                return (a, b) if a else (b, "")
        except Exception as e:
            logger.debug(f"Failed to get cleaned: {e}")
        return ("", "")

    @staticmethod
    def _extract_cram_md5_username(response_b64: str) -> str:
        """Extract username from CRAM-MD5 response (base64-encoded 'user digest')."""
        import base64

        try:
            decoded = base64.b64decode(response_b64).decode("ascii", errors="ignore")
            if " " in decoded:
                return decoded.rsplit(" ", 1)[0]
        except Exception as e:
            logger.debug(f"Failed to get decoded: {e}")
        return ""

    def get_flow_id(self, packet) -> str:
        """Build a canonical, direction-independent flow identifier.

        Endpoints are sorted so that both directions of the same TCP/UDP
        stream map to the same flow_id.  This ensures ``GROUP_BY_STREAM``
        produces a single merged table per stream instead of two.

        Returns:
            - TCP/UDP: ``"ip_a:port_a <-> ip_b:port_b"`` (sorted)
            - L2 (no IP layer): ``"mac_a <-> mac_b"`` (sorted)
            - Fallback: ``""``
        """
        try:
            if hasattr(packet, "tcp") or hasattr(packet, "udp"):
                src_ip, dst_ip = self.get_ip_info(packet)
                src_port, dst_port = self.get_port_info(packet)
                if src_ip and dst_ip:
                    a = f"{src_ip}:{src_port}"
                    b = f"{dst_ip}:{dst_port}"
                    if a > b:
                        a, b = b, a
                    return f"{a} <-> {b}"
            elif hasattr(packet, "eth"):
                src_mac, dst_mac = self.get_mac_info(packet)
                if src_mac and dst_mac:
                    a, b = sorted([src_mac, dst_mac])
                    return f"{a} <-> {b}"
        except Exception as e:
            self.logger.debug("get_flow_id failed: %s", e)
        return ""

    def get_stream_id(self, packet) -> str:
        """Extract tcp.stream or udp.stream index from packet.

        These are numeric stream indices assigned by tshark (e.g. "0", "1").
        Returns empty string for L2 protocols or when unavailable.
        """
        try:
            if hasattr(packet, "tcp"):
                val = self.get_field(packet.tcp, "stream")
                if val is not None:
                    return str(val)
            elif hasattr(packet, "udp"):
                val = self.get_field(packet.udp, "stream")
                if val is not None:
                    return str(val)
        except Exception as e:
            self.logger.debug("get_stream_id failed: %s", e)
        return ""

    # -------------------------------------------------------------------------
    # Direction / endpoint-role detection
    # -------------------------------------------------------------------------

    @staticmethod
    def _port_from_filter_expr(expr: str) -> Optional[int]:
        """Parse the port from a tshark decode-as filter, e.g. 'tcp.port==8502'."""
        if "==" not in expr:
            return None
        try:
            return int(expr.split("==", 1)[1].strip())
        except (ValueError, IndexError):
            return None

    def configure_ports(self, decode_as_map: Optional[Dict[str, str]] = None) -> Set[int]:
        """Extend this listener's known server ports from runtime overrides.

        Called once by the scanner after it resolves the effective decode-as
        map, so the port tier of :meth:`resolve_direction` honours non-standard
        ports the user mapped to this protocol (e.g.
        ``--decode-as 'tcp.port==8502,modbus'``).  The listener's own
        ``OVERRIDE_PREFS`` port bindings are folded in too.

        ``known_server_ports`` therefore becomes:
        canonical ``SERVER_PORTS`` ∪ ``OVERRIDE_PREFS`` ports ∪ decode-as ports
        whose dissector matches ``DISSECTOR_NAMES`` (default: ``PROTOCOL_NAME``).
        """
        names = {n.lower() for n in (self.DISSECTOR_NAMES or (self.PROTOCOL_NAME,)) if n}

        if decode_as_map:
            for filter_expr, dissector in decode_as_map.items():
                if not dissector or dissector.lower() not in names:
                    continue
                port = self._port_from_filter_expr(filter_expr)
                if port:
                    self._known_server_ports.add(port)

        # Fold in this listener's own OVERRIDE_PREFS port bindings (e.g.
        # modbus's {"mbtcp.tcp.port": "502"}).  Only this listener's prefs are
        # consulted, never another protocol's, so no cross-contamination.
        own_prefs = getattr(self, "OVERRIDE_PREFS", None)
        if own_prefs:
            for pref_key, pref_val in own_prefs.items():
                if not pref_key.lower().endswith((".tcp.port", ".udp.port", ".port")):
                    continue
                try:
                    self._known_server_ports.add(int(str(pref_val).strip()))
                except (ValueError, TypeError):
                    continue

        return self._known_server_ports

    def resolve_direction(
        self,
        packet,
        native: Optional[bool] = None,
        *,
        src_ip: Optional[str] = None,
        dst_ip: Optional[str] = None,
        src_port: Optional[int] = None,
        dst_port: Optional[int] = None,
        flow_id: Optional[str] = None,
    ) -> DirectionResult:
        """Resolve client/server roles + request/response direction for a packet.

        Port-independent cascade, highest confidence first (see
        :class:`DirectionResult`):

        1. **native** -- caller passes ``True`` (request) / ``False`` (response)
           read from the protocol's own request/response field (e.g.
           ``dns.flags.response``, ``s7comm.header.rosctr``, ``cip.rr``). This
           is single-packet, port-independent and authoritative.
        2. **known server port** -- one endpoint is on a port in
           ``self._known_server_ports`` (canonical ``SERVER_PORTS`` plus user
           ``--decode-as`` / ``OVERRIDE_PREFS`` overrides). The server-port side
           is the server.
        3. **heuristic** -- no native signal and neither port is known: the
           lower port is treated as the server (well-known < ephemeral); when
           ports are equal/absent, the first endpoint seen in the flow is the
           client. Result is marked ``inferred``.

        Pass ``native=None`` for protocols with no request/response indicator
        (e.g. Modbus) to fall through to tiers 2-3.  Unlike the old hardcoded
        ``dst_port == 502`` checks, this never *drops* a packet on a
        non-standard port -- it always returns a best-effort direction.
        """
        if src_ip is None or dst_ip is None:
            s, d = self.get_ip_info(packet)
            src_ip = s if src_ip is None else src_ip
            dst_ip = d if dst_ip is None else dst_ip
        if src_port is None or dst_port is None:
            sp, dp = self.get_port_info(packet)
            src_port = sp if src_port is None else src_port
            dst_port = dp if dst_port is None else dst_port

        def _request() -> DirectionResult:
            return DirectionResult(True, src_ip, dst_ip, src_port, dst_port, conf, inferred)

        def _response() -> DirectionResult:
            return DirectionResult(False, dst_ip, src_ip, dst_port, src_port, conf, inferred)

        # Tier 1: protocol-native request/response signal.
        if native is not None:
            conf, inferred = "native", False
            return _request() if native else _response()

        # Tier 2: known server port (canonical + user --decode-as / prefs).
        dst_is_server = dst_port in self._known_server_ports
        src_is_server = src_port in self._known_server_ports
        if dst_is_server != src_is_server:  # exactly one side is a known server
            conf, inferred = "port", False
            return _request() if dst_is_server else _response()

        # Tier 3: heuristic fallback.
        conf, inferred = "heuristic", True
        if src_port and dst_port and src_port != dst_port:
            # Lower port == server (well-known ports are numerically smaller
            # than ephemeral client ports).
            return _request() if dst_port < src_port else _response()
        # Ports equal/absent (L2, or both ephemeral): first endpoint seen in
        # the flow is the client/initiator.
        key = flow_id or self.get_flow_id(packet) or f"{src_ip}->{dst_ip}"
        initiator = self._flow_initiator.setdefault(key, src_ip)
        return _response() if initiator == dst_ip else _request()

    def _format_details_string(self, ix: ProtocolInteraction) -> str:
        """Build 'Col=val Col2=val2' from PROTOCOL_COLUMNS + _format_protocol_columns.

        Used by the scanner to build the Details column of the unified table.
        Falls back to ix.summary when PROTOCOL_COLUMNS is not set.
        """
        if not self.PROTOCOL_COLUMNS:
            return ix.summary or ""
        try:
            values = self._format_protocol_columns(ix)
        except NotImplementedError as e:
            self.logger.debug(f"Failed to get values: {e}")
            return ix.summary or ""
        # Column names that are too generic to add as "Col=" prefix
        _BARE_COLS = {"detail", "details", "info"}
        parts = []
        op = ix.operation
        for col, val in zip(self.PROTOCOL_COLUMNS, values):
            if val is not None and val != "":
                if col == "operation" or str(val) == op:
                    continue  # already shown in unified table's Operation column
                if col in _BARE_COLS:
                    parts.append(str(val))
                else:
                    parts.append(f"{col}={val}")
        return " ".join(parts)

    @staticmethod
    def _format_ip_port(ip: str, port: int) -> str:
        """Central ip:port formatter for unified table Src/Dst columns."""
        if port:
            return f"{ip}:{port}"
        return ip

    # -------------------------------------------------------------------------
    # Credential/hash collection for scanner
    # -------------------------------------------------------------------------

    def _collect_credentials(self) -> List[List[str]]:
        """Normalize raw cred dicts into rows: [protocol, type, username, server, client, secret].

        Called by the scanner to build the unified credential table. The
        *secret* column carries the actual credential material (password,
        community string, ...) so file export includes it, not just console.
        """
        if not hasattr(self, "get_credentials_summary"):
            return []
        creds = self.get_credentials_summary()
        if not creds:
            return []
        proto = self.PROTOCOL_NAME.upper()
        rows = []
        for c in creds:
            cred_type = c.get("credential_type") or c.get("auth_method") or ""
            username = (
                c.get("username")
                or c.get("value")
                or c.get("password")
                or c.get("auth_string")
                or c.get("auth_data")
                or c.get("auth_value")
                or ""
            )
            secret = (
                c.get("password")
                or c.get("community_or_username")
                or c.get("secret")
                or c.get("hashcat_format")
                or c.get("hash_value")
                or ""
            )
            # Avoid echoing the username back as its own "secret"
            if secret == username:
                secret = ""
            server = (
                c.get("server_ip")
                or c.get("server")
                or c.get("dest_ip")
                or c.get("plc_ip")
                or c.get("router_ip")
                or c.get("peer_ip")
                or ""
            )
            port = c.get("server_port") or c.get("dest_port") or 0
            if server and port:
                server = f"{server}:{port}"
            client = (
                c.get("client_ip")
                or c.get("source_ip")
                or c.get("nas")
                or c.get("client")
                or c.get("local_ip")
                or ""
            )
            rows.append([c.get("protocol", proto), cred_type, username, server, client, secret])
        return rows

    def _collect_hashes(self) -> List[List[str]]:
        """Normalize raw hash dicts into rows: [protocol, type, username, server, client, secret].

        Called by the scanner to build the unified credential table. The
        *secret* column carries the crackable hash (hashcat string when
        available) so file export includes it, not just console.
        """
        if not hasattr(self, "get_hashes_summary"):
            return []
        hashes = self.get_hashes_summary()
        if not hashes:
            return []
        proto = self.PROTOCOL_NAME.upper()
        rows = []
        for h in hashes:
            hash_type = h.get("hash_type", "")
            username = h.get("username", "")
            domain = h.get("domain", "")
            if domain:
                username = f"{domain}\\{username}" if username else domain
            server = h.get("server_ip", "")
            client = h.get("client_ip", "")
            # Prefer the ready-to-crack hashcat string; fall back to the raw
            # hash value. Incomplete captures (e.g. NTLM without Type 2
            # challenge) surface their INCOMPLETE marker instead.
            secret = (
                h.get("hashcat_format")
                or h.get("hash_value")
                or h.get("response")
                or h.get("challenge_response")
                or ""
            )
            rows.append([h.get("protocol", proto), hash_type, username, server, client, secret])
        return rows

    # -------------------------------------------------------------------------
    # Testing API
    # -------------------------------------------------------------------------

    def feed_packet(self, packet) -> None:
        """Feed a single PyShark packet for testing."""
        self._safe_process_packet(packet)

    def feed_packets(self, packets: Iterator) -> Dict[str, "DiscoveredDevice"]:
        """Feed multiple packets and return discovered devices."""
        for packet in packets:
            self._safe_process_packet(packet)
        return self.discovered_devices

    # -------------------------------------------------------------------------
    # Harvest API -- scanner calls this after packet processing
    # -------------------------------------------------------------------------

    def harvest(self) -> Dict[str, Any]:
        """Return structured harvest data for the scanner pipeline.

        The base implementation returns only write/control alerts.
        Interaction tables and credential tables are built centrally by the
        scanner (unified across all protocols).

        Subclasses may override to add custom info tables (PLC identity,
        OPC UA endpoints, etc.) and/or a results dict.

        Returns dict with optional keys:
            "tables": list of {"headers": list, "rows": list, "title": str}
            "results": dict of key->value to merge into scanner results
            "alerts": list of {"level": str, "message": str}
            "log_messages": list of {"level": str, "message": str}
        """
        tables: List[Dict[str, Any]] = []
        alerts: List[Dict[str, str]] = []
        proto = self.PROTOCOL_NAME.upper()

        # --- write / control operation alerts ------------------------------
        if hasattr(self, "get_write_operations"):
            writes = self.get_write_operations()
            for w in writes:
                client = w.get("client", "")
                server = self._format_endpoint_from_dict(w, "server")
                count = w.get("write_count", 0)
                alerts.append(
                    {
                        "level": "fail",
                        "category": "write_alert",
                        "message": (f"{proto} WRITE: {client} -> {server} ({count} writes)"),
                    }
                )

        if hasattr(self, "get_control_operations"):
            controls = self.get_control_operations()
            for ctrl in controls:
                controlling = ctrl.get("controlling", "")
                controlled = self._format_endpoint_from_dict(ctrl, "controlled")
                count = ctrl.get("control_count", 0)
                alerts.append(
                    {
                        "level": "fail",
                        "category": "control_alert",
                        "message": (
                            f"{proto} CONTROL: {controlling} -> {controlled}"
                            f" ({count} control commands)"
                        ),
                    }
                )

        if not tables and not alerts:
            return {}

        return {
            "tables": tables,
            "alerts": alerts,
        }

    def _format_protocol_columns(self, ix: ProtocolInteraction) -> List[Any]:
        """Return protocol-specific cells.  Subclasses override this.

        Must return a list matching ``PROTOCOL_COLUMNS`` in length.
        Used by ``_format_details_string()`` to build the unified table.
        """
        raise NotImplementedError(
            f"{type(self).__name__} sets PROTOCOL_COLUMNS but does not "
            "override _format_protocol_columns()"
        )

    @staticmethod
    def _format_endpoint_from_dict(data: Dict[str, Any], ip_key: str = "server") -> str:
        """Format an IP address with port when available.

        Checks for ``server_port``, ``port``, or ``controlled_port`` in *data*
        and appends to the IP.  Returns e.g. ``"10.0.0.1:4840"`` or plain IP
        if no port is found.
        """
        ip = data.get(ip_key, "")
        port = data.get("server_port") or data.get(f"{ip_key}_port") or data.get("port") or 0
        if port:
            return f"{ip}:{port}"
        return ip

    # -------------------------------------------------------------------------
    # Device creation helpers
    # -------------------------------------------------------------------------

    def _add_device(
        self,
        key: str,
        device: "DiscoveredDevice",
    ) -> None:
        """Thread-safe device addition."""
        with self._lock:
            if key not in self.discovered_devices:
                self.discovered_devices[key] = device
            else:
                self.discovered_devices[key].last_seen = datetime.now().isoformat()

    def _ensure_device(
        self,
        key: str,
        ip: str,
        *,
        mac: str = "",
        name: str = "",
        device_type: str = "",
        manufacturer: str = "",
        data_attr: str = "",
        protocol_data: Optional[Dict[str, Any]] = None,
    ) -> Tuple["DiscoveredDevice", bool]:
        """Thread-safe device creation or update.

        Returns:
            Tuple of (device, is_new). On existing devices, last_seen is
            updated automatically.
        """
        from oida.protocols.discovery.model import DiscoveredDevice

        with self._lock:
            if key in self.discovered_devices:
                device = self.discovered_devices[key]
                device.last_seen = datetime.now().isoformat()
                return device, False

            now = datetime.now().isoformat()
            device = DiscoveredDevice(
                mac_address=mac,
                ip_addresses=[ip] if ip else [],
                name=name,
                manufacturer=manufacturer,
                device_type=device_type,
                discovered_by=[self.PROTOCOL_NAME],
                first_seen=now,
                last_seen=now,
            )
            if data_attr and protocol_data is not None:
                setattr(device, data_attr, protocol_data)
            self.discovered_devices[key] = device
            return device, True

    def _register_device(
        self,
        ip: str,
        mac: str = "",
        *,
        role: str = "",
        device_type: str = "",
        data_attr: str = "",
        protocol_data: Optional[Dict[str, Any]] = None,
        name: str = "",
        manufacturer: str = "",
    ) -> Tuple[Optional["DiscoveredDevice"], bool]:
        """High-level device registration with IP validation and MAC vendor lookup.

        Combines :meth:`is_valid_discovered_ip` validation,
        :func:`lookup_mac_vendor`, key generation, and :meth:`_ensure_device`
        into a single call.

        The device key is generated as ``{PROTOCOL_NAME}-{role}:{ip}`` when
        *role* is provided, or ``{PROTOCOL_NAME}:{ip}`` otherwise.

        Returns ``(None, False)`` when the IP is invalid (broadcast, loopback,
        multicast, etc.).
        """
        from oida.protocols.discovery.netutil import is_valid_discovered_ip, lookup_mac_vendor

        if not is_valid_discovered_ip(ip):
            return None, False

        if mac and not manufacturer:
            vendor = lookup_mac_vendor(mac)
            if vendor and vendor != "Unknown":
                manufacturer = vendor

        if role:
            key = f"{self.PROTOCOL_NAME}-{role}:{ip}"
        else:
            key = f"{self.PROTOCOL_NAME}:{ip}"

        return self._ensure_device(
            key,
            ip,
            mac=mac,
            name=name,
            device_type=device_type,
            manufacturer=manufacturer,
            data_attr=data_attr,
            protocol_data=protocol_data,
        )

    def _display_cert_info(
        self,
        cert_der: bytes,
        protocol: str = "",
        target: str = "",
    ) -> Optional[Dict[str, Any]]:
        """Parse and check a certificate via the central display_cert_info.

        Calls :func:`~oida.utils.security_findings.display_cert_info` which
        parses the DER certificate, logs it, and runs security checks.

        Gated by the ``_x509`` flag (set via ``--x509`` / ``-X``).
        Returns the cert info dict (with ``issues`` key) or *None*.
        """
        if not getattr(self, "_x509", False):
            return None
        try:
            from oida.utils.security_findings import display_cert_info

            return display_cert_info(
                logger=self.logger,
                cert=cert_der,
                protocol=protocol or self.PROTOCOL_NAME,
                target=target,
            )
        except Exception as e:
            self.logger.debug(f"Certificate parse error: {e}")
            return None

    def _get_timestamp(self) -> str:
        """Get current ISO timestamp."""
        return datetime.now().isoformat()
