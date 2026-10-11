"""ASF-RMCP / IPMI BMC discovery (IPMIScanner, UDP 623 presence ping)."""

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
    validate_timeout,
    validate_subnet,
)
from oida.utils.rate_limiter import sendto
from oida.utils.ics_logger import get_module_logger


logger = get_module_logger(__name__)


# IANA enterprise numbers commonly seen in ASF Presence Pong replies.
_ASF_IANA_VENDORS = {
    343: "Intel",
    674: "Dell",
    11: "HP/HPE",
    2: "IBM",
    47488: "Supermicro",
    4542: "ASF",  # the ASF spec enterprise itself
}


class IPMIScanner:
    """ASF-RMCP / IPMI BMC discovery (UDP 623).

    Sends an ASF Presence Ping; a Presence Pong identifies a baseboard
    management controller (HP iLO, Dell iDRAC, Supermicro, Intel AMT/vPro).
    The Pong's supported-entities byte tells us whether IPMI is supported.

    Protocol (per DMTF DSP0136 + gopacket layers/asf.go):
    - RMCP header (4 bytes): 06 00 FF 06   (ver 1.0, seq 0xFF, class 0x06=ASF)
    - ASF header (8 bytes): enterprise 00 00 11 BE (4542) + msg-type + tag
        + reserved 00 + data-len
    - Presence Ping  msg-type = 0x80, data-len = 0x00  -> 12-byte probe
    - Presence Pong  msg-type = 0x40, data-len = 0x10  + 16-byte data block:
        enterprise(4 BE) + OEM(4) + supported-entities(1) + interactions(1)
        + reserved(6). Entities bit7 (0x80) = IPMI supported, bit0 = ASFv1.

    OT-safety: safe - a single read-only capability ping, no auth touched.

    References:
    - https://www.dmtf.org/sites/default/files/standards/documents/DSP0136.pdf
    - https://github.com/google/gopacket/blob/master/layers/asf.go
    - https://github.com/google/gopacket/blob/master/layers/asf_presencepong.go
    """

    PORT = 623
    ASF_ENTERPRISE = 4542  # 0x000011BE
    MSG_PRESENCE_PING = 0x80
    MSG_PRESENCE_PONG = 0x40
    _MESSAGE_TAG = 0x10  # caller-chosen; echoed back in the Pong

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

    def _build_probe(self) -> bytes:
        """Build the 12-byte ASF Presence Ping."""
        rmcp = b"\x06\x00\xff\x06"  # ver, reserved, seq=0xFF, class=0x06 (ASF)
        asf = (
            struct.pack(">I", self.ASF_ENTERPRISE)  # 00 00 11 BE
            + bytes((self.MSG_PRESENCE_PING,))  # message type 0x80
            + bytes((self._MESSAGE_TAG,))  # message tag
            + b"\x00"  # reserved
            + b"\x00"  # data length = 0
        )
        return rmcp + asf

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Broadcast the Presence Ping and collect Pong replies."""
        sock = None
        try:
            sock = create_udp_socket(self.interface, timeout=0.5, broadcast=True)
            probe = self._build_probe()
            broadcast_addrs = get_all_broadcast_addresses(self.interface, self.subnet)
            for i, addr in enumerate(broadcast_addrs):
                sendto(sock, probe, (addr, self.PORT))
                logger.debug(f"IPMI: sent ASF Presence Ping to {addr}:{self.PORT}")
                if i < len(broadcast_addrs) - 1:
                    time.sleep(0.1)

            start_time = time.time()
            while time.time() - start_time < self.timeout:
                try:
                    data, addr = sock.recvfrom(4096)
                    device = self._parse_response(data, addr[0])
                    if device:
                        with self._lock:
                            self.discovered_devices[addr[0]] = device
                            logger.debug(f"IPMI: found BMC at {addr[0]}")
                except TimeoutError:
                    continue
                except OSError as e:
                    logger.debug(f"IPMI socket error: {e}")

            logger.info(f"IPMI found {len(self.discovered_devices)} BMCs")
        except OSError as e:
            logger.warning(f"IPMI discovery socket error: {e}")
        except Exception as e:
            logger.warning(f"IPMI discovery failed: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except OSError as e:
                    logger.debug(f"sock.close(): {e}")
        return self.discovered_devices

    def _parse_response(self, data: bytes, ip: str) -> Optional[DiscoveredDevice]:
        """Parse an ASF Presence Pong into a DiscoveredDevice.

        Full Pong = RMCP(4) + ASF header(8) + data block(16) = 28 bytes. We
        validate the RMCP ASF class and the Pong message type, then read the
        supported-entities byte (offset 20) for the IPMI flag.
        """
        # Need at least through the supported-entities byte at offset 20.
        if len(data) < 21:
            return None
        # RMCP version 1.0 (0x06) and class 0x06 (ASF) at byte 3.
        if data[0] != 0x06 or (data[3] & 0x7F) != 0x06:
            return None
        # ASF message type (offset 8) must be Presence Pong.
        if data[8] != self.MSG_PRESENCE_PONG:
            return None

        # 16-byte data block begins at offset 12.
        entities = data[20]
        interactions = data[21] if len(data) >= 22 else 0
        block_enterprise = struct.unpack_from(">I", data, 12)[0] if len(data) >= 16 else 0
        oem = data[16:20].hex() if len(data) >= 20 else ""

        ipmi_supported = bool(entities & 0x80)
        asfv1 = bool(entities & 0x01)
        security_ext = bool(interactions & 0x80)
        dash = bool(interactions & 0x20)

        vendor = _ASF_IANA_VENDORS.get(block_enterprise, "")

        ipmi_data: Dict[str, Any] = {
            "ipmi_supported": ipmi_supported,
            "asf_v1": asfv1,
            "security_extensions": security_ext,
            "dash": dash,
            "iana_enterprise": block_enterprise,
            "oem": oem,
        }
        if vendor:
            ipmi_data["vendor"] = vendor

        device_type = "BMC (IPMI)" if ipmi_supported else "ASF-RMCP Device"
        description = "IPMI baseboard management controller" if ipmi_supported else "ASF device"

        return DiscoveredDevice(
            ip_addresses=[ip] if ip else [],
            name=f"{vendor} BMC ({ip})" if vendor else f"BMC ({ip})",
            manufacturer=vendor or "Unknown",
            device_type=device_type,
            description=description,
            discovered_by=["ipmi"],
            discovery_reasons=["ipmi:asf-pong"],
            first_seen=datetime.now().isoformat(),
            last_seen=datetime.now().isoformat(),
            ipmi_data=ipmi_data,
        )
