"""Art-Net ArtPoll lighting-node discovery (ArtNetScanner, UDP 6454, broadcast).

References:
- Art-Net ArtPoll/ArtPollReply field layout:
  https://github.com/jsimonetti/go-artnet/blob/master/packet/artpollreply.go
  https://github.com/jsimonetti/go-artnet/blob/master/packet/artpoll.go
"""

import struct
import threading
import time
from datetime import datetime
from typing import Any, Dict, Optional

from oida.protocols.discovery.model import DiscoveredDevice
from oida.protocols.discovery.netutil import (
    create_udp_socket,
    get_all_broadcast_addresses,
    validate_interface,
    validate_subnet,
    validate_timeout,
)
from oida.utils.rate_limiter import sendto
from oida.utils.ics_logger import get_module_logger


logger = get_module_logger(__name__)


class ArtNetScanner:
    """Art-Net lighting-node discovery via ArtPoll (UDP 6454, broadcast).

    A single ArtPoll broadcast makes every Art-Net node reply with an
    ArtPollReply carrying IP, MAC, short/long name, OEM and firmware.

    Protocol (per Art-Net 4 spec + go-artnet):
    - ArtPoll probe (14 bytes): "Art-Net\\0" + OpCode 0x2000 (wire LE 00 20)
        + ProtVer 14 (00 0e) + TalkToMe + Priority.
    - ArtPollReply (>=239 bytes): OpCode 0x2100 (wire LE 00 21);
        IPAddress@10 (4), Port@14 (0x1936), ShortName@26 (18, ASCIIZ),
        LongName@44 (64, ASCIIZ), Oem@20 (2), ESTAman@24 (2), MAC@201 (6).

    OT-safety: safe - single read-only broadcast.
    """

    PORT = 6454
    ARTNET_ID = b"Art-Net\x00"
    OP_POLL = 0x2000
    OP_POLL_REPLY = 0x2100
    PROT_VER = 14

    # ArtPollReply field offsets (per go-artnet struct layout).
    _OFF_OPCODE = 8
    _OFF_IP = 10
    _OFF_PORT = 14
    _OFF_OEM = 20
    _OFF_ESTA = 24
    _OFF_SHORTNAME = 26
    _OFF_LONGNAME = 44
    _OFF_MAC = 201
    _MIN_LEN = _OFF_MAC + 6  # must reach the MAC field

    def __init__(self, interface: str, subnet: Optional[str] = None, timeout: int = 10):
        self.interface = validate_interface(interface)
        self.subnet = validate_subnet(subnet)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()

    def _build_probe(self) -> bytes:
        """Build the ArtPoll packet (OpCode + ProtVer little/expected wire bytes)."""
        return (
            self.ARTNET_ID
            + struct.pack("<H", self.OP_POLL)  # 00 20 on the wire
            + bytes((self.PROT_VER >> 8, self.PROT_VER & 0xFF))  # 00 0e
            + b"\x00"  # TalkToMe
            + b"\x00"  # Priority
        )

    def scan(self) -> Dict[str, DiscoveredDevice]:
        sock = None
        try:
            sock = create_udp_socket(self.interface, timeout=2.0, broadcast=True)
            for addr in get_all_broadcast_addresses(self.interface, self.subnet):
                sendto(sock, self._build_probe(), (addr, self.PORT))
                logger.debug(f"Art-Net: sent ArtPoll to {addr}:{self.PORT}")

            start_time = time.time()
            while time.time() - start_time < self.timeout:
                try:
                    data, addr = sock.recvfrom(65535)
                    device = self._parse_response(data, addr[0])
                    if device:
                        with self._lock:
                            key = device.ip_addresses[0] if device.ip_addresses else addr[0]
                            self.discovered_devices[key] = device
                            logger.debug(f"Art-Net: found {key}")
                except TimeoutError:
                    pass
                except OSError as e:
                    logger.debug(f"Art-Net recv error: {e}")

            logger.info(f"Art-Net found {len(self.discovered_devices)} devices")
        except OSError as e:
            logger.warning(f"Art-Net socket error: {e}")
        except Exception as e:
            logger.warning(f"Art-Net discovery failed: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except OSError as e:
                    logger.debug(f"sock.close(): {e}")
        return self.discovered_devices

    @staticmethod
    def _asciiz(chunk: bytes) -> str:
        """Decode a NUL-terminated ASCII field."""
        return chunk.split(b"\x00", 1)[0].decode("ascii", "replace").strip()

    def _parse_response(self, data: bytes, ip: str) -> Optional[DiscoveredDevice]:
        """Parse an ArtPollReply into a DiscoveredDevice."""
        if len(data) < self._MIN_LEN or not data.startswith(self.ARTNET_ID):
            return None
        opcode = struct.unpack_from("<H", data, self._OFF_OPCODE)[0]
        if opcode != self.OP_POLL_REPLY:
            return None

        node_ip = ".".join(str(b) for b in data[self._OFF_IP : self._OFF_IP + 4])
        short_name = self._asciiz(data[self._OFF_SHORTNAME : self._OFF_SHORTNAME + 18])
        long_name = self._asciiz(data[self._OFF_LONGNAME : self._OFF_LONGNAME + 64])
        mac = ":".join(f"{b:02x}" for b in data[self._OFF_MAC : self._OFF_MAC + 6])
        oem = struct.unpack_from(">H", data, self._OFF_OEM)[0]
        # ArtPollReply sends OemHi/OemLo but EstaManLo/EstaManHi: the ESTA code
        # is the one little-endian field in the reply.
        esta = struct.unpack_from("<H", data, self._OFF_ESTA)[0]

        artnet_data: Dict[str, Any] = {
            "short_name": short_name,
            "long_name": long_name,
            "oem": f"0x{oem:04x}",
            "esta_manufacturer": f"0x{esta:04x}",
            "node_ip": node_ip,
        }
        artnet_data = {k: v for k, v in artnet_data.items() if v}

        # MAC of all zeros means the node didn't report one.
        mac_out = mac if mac != "00:00:00:00:00:00" else ""
        # A node may report 0.0.0.0; fall back to the packet source IP.
        ip_addresses = [node_ip] if node_ip != "0.0.0.0" else ([ip] if ip else [])

        return DiscoveredDevice(
            mac_address=mac_out,
            ip_addresses=ip_addresses,
            name=short_name or long_name or f"Art-Net Node ({ip})",
            manufacturer=f"ESTA 0x{esta:04x}",
            model=long_name or short_name,
            device_type="Lighting Controller",
            description=long_name or "Art-Net node",
            discovered_by=["artnet"],
            discovery_reasons=["artnet:ArtPollReply"],
            first_seen=datetime.now().isoformat(),
            last_seen=datetime.now().isoformat(),
            artnet_data=artnet_data,
        )
