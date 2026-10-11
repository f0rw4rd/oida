"""Service Location Protocol discovery (SLPScanner, UDP 427, multicast
239.255.255.253).
"""

import struct
import threading
import time
from datetime import datetime
from typing import Any, Dict, Optional

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import (
    create_udp_socket,
    validate_interface,
    validate_timeout,
    validate_subnet,
)
from oida.utils.rate_limiter import sendto
from oida.utils.ics_logger import get_module_logger


logger = get_module_logger(__name__)


class SLPScanner:
    """Service Location Protocol discovery (UDP 427, mcast 239.255.255.253).

    A multicast SrvRqst for ``service:service-agent`` makes SLP service agents
    (VMware ESXi, printers, IPMI, many appliances) reply, surfacing advertised
    service URLs.

    Protocol (per RFC 2608):
    - SLP v2 header: version(0x02) + function-id + length(3 BE) + flags(2)
        + next-ext-offset(3) + XID(2) + lang-tag-len(2) + lang-tag.
    - SrvRqst body: PRList, service-type, scope-list, predicate, SLP-SPI
        (each a uint16-BE length + UTF-8 string).
    - Replies: SrvRply(2) = error(2)+url-count(2)+URL entries; SAAdvert(11)
        and DAAdvert(8) carry the agent's own URL.

    OT-safety: caution - SLP is a known amplification vector (CVE-2023-29552);
    we send a single multicast SrvRqst and never spoof the source.

    References:
    - https://www.ietf.org/rfc/rfc2608.txt
    """

    MULTICAST_ADDR = "239.255.255.253"
    PORT = 427
    FUNC_SRVRQST = 1
    FUNC_SRVRPLY = 2
    FUNC_DAADVERT = 8
    FUNC_SAADVERT = 11

    def __init__(
        self,
        interface: str,
        subnet: Optional[str] = None,
        timeout: float = 5.0,
    ):
        self.interface = validate_interface(interface)
        self.subnet = validate_subnet(subnet)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()

    def _build_probe(self, service_type: str = "service:service-agent") -> bytes:
        """Build a multicast SrvRqst for the given service type, scope DEFAULT."""
        lang = b"en"

        def s(b: bytes) -> bytes:
            return struct.pack(">H", len(b)) + b

        body = (
            s(b"")  # PRList (empty)
            + s(service_type.encode("utf-8"))
            + s(b"DEFAULT")  # scope-list
            + s(b"")  # predicate
            + s(b"")  # SLP SPI
        )
        # Header is 14 bytes + lang tag; total length spans header+body.
        total_len = 14 + len(lang) + len(body)
        header = (
            bytes((2, self.FUNC_SRVRQST))  # version, function-id
            + total_len.to_bytes(3, "big")  # length (24-bit)
            + struct.pack(">H", 0x2000)  # flags: REQUEST MCAST
            + (0).to_bytes(3, "big")  # next extension offset
            + struct.pack(">H", 1)  # XID
            + struct.pack(">H", len(lang))  # lang tag length
            + lang
        )
        return header + body

    def scan(self) -> Dict[str, DiscoveredDevice]:
        sock = None
        try:
            sock = create_udp_socket(self.interface, timeout=2.0, multicast_ttl=2)
            sendto(sock, self._build_probe(), (self.MULTICAST_ADDR, self.PORT))
            logger.debug(f"SLP: sent SrvRqst to {self.MULTICAST_ADDR}:{self.PORT}")

            start_time = time.time()
            while time.time() - start_time < self.timeout:
                try:
                    data, addr = sock.recvfrom(8192)
                    device = self._parse_response(data, addr[0])
                    if device:
                        with self._lock:
                            self.discovered_devices[addr[0]] = device
                            logger.debug(f"SLP: found {addr[0]}")
                except TimeoutError:
                    pass
                except OSError as e:
                    logger.debug(f"SLP socket error: {e}")

            logger.info(f"SLP found {len(self.discovered_devices)} agents")
        except OSError as e:
            logger.warning(f"SLP discovery socket error: {e}")
        except Exception as e:
            logger.warning(f"SLP discovery failed: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except OSError as e:
                    logger.debug(f"sock.close(): {e}")
        return self.discovered_devices

    def _parse_response(self, data: bytes, ip: str) -> Optional[DiscoveredDevice]:
        """Parse an SLP reply (SrvRply / SAAdvert / DAAdvert) into a device."""
        if len(data) < 16 or data[0] != 0x02:
            return None
        func = data[1]
        lang_len = struct.unpack_from(">H", data, 12)[0]
        body_off = 14 + lang_len
        if body_off > len(data):
            return None
        body = data[body_off:]

        urls: list = []
        kind = ""
        try:
            if func == self.FUNC_SRVRPLY:
                kind = "SrvRply"
                # error-code(2) + url-entry-count(2) + entries
                if len(body) < 4:
                    return None
                count = struct.unpack_from(">H", body, 2)[0]
                pos = 4
                for _ in range(count):
                    # reserved(1) + lifetime(2) + url-len(2) + url + auth-count(1)
                    if pos + 5 > len(body):
                        break
                    url_len = struct.unpack_from(">H", body, pos + 3)[0]
                    url = body[pos + 5 : pos + 5 + url_len].decode("utf-8", "replace")
                    urls.append(url)
                    pos += 5 + url_len + 1  # skip auth-count (assume 0 auth blocks)
            elif func == self.FUNC_SAADVERT:
                kind = "SAAdvert"
                # URL-len(2) + URL
                if len(body) >= 2:
                    url_len = struct.unpack_from(">H", body, 0)[0]
                    urls.append(body[2 : 2 + url_len].decode("utf-8", "replace"))
            elif func == self.FUNC_DAADVERT:
                kind = "DAAdvert"
                # error(2) + boot-timestamp(4) + URL-len(2) + URL
                if len(body) >= 8:
                    url_len = struct.unpack_from(">H", body, 6)[0]
                    urls.append(body[8 : 8 + url_len].decode("utf-8", "replace"))
            else:
                return None
        except (struct.error, UnicodeDecodeError) as e:
            logger.debug(f"SLP parse error: {e}")
            return None

        urls = [u for u in urls if u]
        slp_data: Dict[str, Any] = {"message": kind, "urls": urls}

        return DiscoveredDevice(
            ip_addresses=[ip] if ip else [],
            name=f"SLP Agent ({ip})",
            manufacturer="",
            device_type="SLP Service Agent",
            description=f"SLP {kind}: {', '.join(urls)}" if urls else f"SLP {kind}",
            discovered_by=["slp"],
            discovery_reasons=[f"slp:{kind}"],
            first_seen=datetime.now().isoformat(),
            last_seen=datetime.now().isoformat(),
            slp_data=slp_data,
        )
