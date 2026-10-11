"""BACnet building automation discovery (BACnetScanner, Who-Is broadcast)."""

import struct
import threading
import time
from datetime import datetime
from typing import Dict, Optional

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


class BACnetScanner:
    """BACnet device discovery via Who-Is broadcast

    BACnet uses UDP port 47808 (0xBAC0) for broadcast discovery.
    Sends Who-Is and listens for I-Am responses.
    """

    BACNET_PORT = 47808

    def __init__(self, interface: str, subnet: Optional[str] = None, timeout: int = 10):
        self.interface = validate_interface(interface)
        self.subnet = validate_subnet(subnet)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Send BACnet Who-Is and collect I-Am responses"""
        try:
            sock = create_udp_socket(self.interface, timeout=2.0, broadcast=True)
            try:
                # Build BACnet Who-Is
                # BVLC header: type (1), function (1), length (2)
                # 0x81 = BACnet/IP, 0x0b = Original-Broadcast-NPDU
                bvlc = struct.pack(">BBH", 0x81, 0x0B, 0)

                # NPDU: version (1), control (1)
                # 0x01 = version, 0x04 = expecting reply, no DNET/SNET
                npdu = struct.pack(">BB", 0x01, 0x04)

                # APDU: Who-Is (unconfirmed request)
                # PDU type (0x10 = unconfirmed), service choice (0x08 = Who-Is)
                apdu = struct.pack(">BB", 0x10, 0x08)

                # Update BVLC length
                packet = bvlc[:2] + struct.pack(">H", 4 + len(npdu) + len(apdu)) + npdu + apdu

                # Send to all broadcast addresses to reach devices on different subnets
                broadcast_addrs = get_all_broadcast_addresses(self.interface, self.subnet)
                for i, broadcast_addr in enumerate(broadcast_addrs):
                    sendto(sock, packet, (broadcast_addr, self.BACNET_PORT))
                    logger.debug(f"BACnet: Sent Who-Is to {broadcast_addr}:{self.BACNET_PORT}")
                    # Small delay between broadcasts to avoid packet bursts
                    if i < len(broadcast_addrs) - 1:
                        time.sleep(0.1)

                # Collect responses (single send only - no resend to avoid OT disruption)
                start_time = time.time()
                while time.time() - start_time < self.timeout:
                    try:
                        data, addr = sock.recvfrom(1500)
                        self._parse_i_am_response(data, addr[0])
                    except TimeoutError:
                        pass  # No resend - OT safety
                    except Exception as e:
                        logger.debug(f"BACnet recv error: {e}")

                logger.info(f"BACnet found {len(self.discovered_devices)} devices")
            finally:
                sock.close()

        except Exception as e:
            logger.error(f"BACnet discovery error: {e}")

        return self.discovered_devices

    def _parse_i_am_response(self, data: bytes, ip: str) -> None:
        """Parse BACnet I-Am response"""
        try:
            if len(data) < 12:
                return

            # Parse BVLC header
            bvlc_type, bvlc_func, bvlc_len = struct.unpack(">BBH", data[:4])

            if bvlc_type != 0x81:  # Not BACnet/IP
                return

            offset = 4

            # Parse NPDU (data[offset] is the version byte, unused)
            npdu_control = data[offset + 1]
            offset += 2

            # Skip DNET/DADR if present
            dnet_present = bool(npdu_control & 0x20)
            if dnet_present:
                dlen = data[offset + 2] if offset + 2 < len(data) else 0
                offset += 3 + dlen  # DNET (2) + DLEN (1) + DADR (dlen)

            # Skip SNET/SADR if present
            if npdu_control & 0x08:  # SNET present
                slen = data[offset + 2] if offset + 2 < len(data) else 0
                offset += 3 + slen  # SNET (2) + SLEN (1) + SADR (slen)

            # Hop count trails the source fields (clause 6.2.2 orders the NPCI as
            # DNET, DLEN, DADR, SNET, SLEN, SADR, Hop Count) and is only present
            # when DNET is. Skipping it before SNET would misread SLEN as SADR[0].
            if dnet_present:
                offset += 1

            if offset >= len(data):
                return

            # Parse APDU
            pdu_type = data[offset] >> 4
            if pdu_type != 1:  # Not unconfirmed request
                return

            service_choice = data[offset + 1] if offset + 1 < len(data) else 0
            if service_choice != 0x00:  # Not I-Am
                return

            offset += 2

            # Parse I-Am content.
            # I-Am-Request (ASHRAE 135 clause 21) carries its four parameters as
            # APPLICATION-tagged primitives, not context-tagged ones:
            #   app tag 12 -> BACnetObjectIdentifier (4 octets)
            #   app tag 2  -> Unsigned: 1st occurrence maxAPDULengthAccepted,
            #                 2nd occurrence vendorID
            #   app tag 9  -> Enumerated segmentationSupported
            # A real I-Am APDU looks like:
            #   10 00 C4 02 00 00 03 22 01 E0 91 00 21 4B
            # The context-tag branches are kept as a fallback for senders that
            # encode the parameters non-conformantly.

            device_instance = 0
            vendor_id = 0
            max_apdu = 0
            unsigned_seen = 0

            while offset < len(data):
                tag = data[offset]
                tag_class = (tag >> 3) & 0x01
                tag_number = tag >> 4
                length = tag & 0x07

                offset += 1

                if tag_number == 0x0F and offset < len(data):
                    # Tag number 15 means the real tag number is in the next octet
                    tag_number = data[offset]
                    offset += 1

                if length in (6, 7):
                    # Opening/closing tag - carries no content octets
                    length = 0
                elif length == 5 and offset < len(data):
                    length = data[offset]
                    offset += 1

                if offset + length > len(data):
                    break

                value = data[offset : offset + length]

                if tag_class == 1:  # context-specific (fallback)
                    if tag_number == 0 and length >= 4:
                        device_instance = struct.unpack(">I", value[:4])[0] & 0x3FFFFF
                    elif tag_number == 1 and length >= 1:
                        max_apdu = int.from_bytes(value, "big")
                    elif tag_number == 3 and length >= 1:
                        vendor_id = int.from_bytes(value, "big")
                elif tag_number == 12 and length >= 4:  # BACnetObjectIdentifier
                    device_instance = struct.unpack(">I", value[:4])[0] & 0x3FFFFF
                elif tag_number == 2 and length >= 1:  # Unsigned
                    unsigned_seen += 1
                    if unsigned_seen == 1:
                        max_apdu = int.from_bytes(value, "big")
                    elif unsigned_seen == 2:
                        vendor_id = int.from_bytes(value, "big")

                offset += length

            bacnet_data = {
                "device_instance": device_instance,
                "vendor_id": vendor_id,
                "vendor_name": self._get_vendor_name(vendor_id),
                "max_apdu": max_apdu,
            }

            with self._lock:
                if ip not in self.discovered_devices:
                    device = DiscoveredDevice(
                        ip_addresses=[ip],
                        name=f"BACnet Device {device_instance}",
                        manufacturer=bacnet_data["vendor_name"],
                        device_type="BACnet Device",
                        discovered_by=["bacnet"],
                        first_seen=datetime.now().isoformat(),
                        last_seen=datetime.now().isoformat(),
                        bacnet_data=bacnet_data,
                    )
                    self.discovered_devices[ip] = device
                else:
                    self.discovered_devices[ip].bacnet_data = bacnet_data
                    self.discovered_devices[ip].last_seen = datetime.now().isoformat()

        except Exception as e:
            logger.debug(f"Error parsing BACnet I-Am from {ip}: {e}")

    def _get_vendor_name(self, vendor_id: int) -> str:
        """Get BACnet vendor name from ID"""
        vendors = {
            0: "ASHRAE",
            2: "The Trane Company",
            5: "Johnson Controls",
            7: "Siemens",
            15: "Honeywell",
            24: "Carrier",
            26: "Schneider Electric",
            95: "Distech Controls",
            105: "Phoenix Contact",
            260: "KMC Controls",
            343: "Beckhoff",
        }
        return vendors.get(vendor_id, f"Vendor {vendor_id}")
