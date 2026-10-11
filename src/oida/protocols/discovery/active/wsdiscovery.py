"""WS-Discovery probe for ONVIF cameras, printers and Windows devices
(WSDiscoveryScanner).
"""

import threading
import time
from datetime import datetime
from typing import Dict

try:
    from defusedxml import ElementTree  # Protect against XML bomb / XXE
except ImportError as _ssdp_xml_err:  # pragma: no cover - release-checked dep
    raise ImportError(
        "SSDP/UPnP parsing requires defusedxml to protect against XXE and XML-bomb "
        "attacks on untrusted UPnP device descriptions. Install with: "
        "pip install oida-ics[discovery]"
    ) from _ssdp_xml_err

from oida.protocols.discovery.model import DiscoveredDevice, classify_device_type
from oida.protocols.discovery.netutil import create_udp_socket, validate_interface, validate_timeout
from oida.utils.rate_limiter import sendto
from oida.utils.ics_logger import get_module_logger


logger = get_module_logger(__name__)


class WSDiscoveryScanner:
    """WS-Discovery (Web Services Dynamic Discovery) scanner

    Discovers devices using SOAP-based WS-Discovery protocol.
    Used by printers, cameras (ONVIF), Windows devices, etc.
    Multicast address: 239.255.255.250:3702
    """

    WSD_MULTICAST_ADDR = "239.255.255.250"
    WSD_PORT = 3702

    # WS-Discovery SOAP envelope for Probe message
    WSD_PROBE_TEMPLATE = """<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"
               xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
               xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">
  <soap:Header>
    <wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>
    <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>
    <wsa:MessageID>urn:uuid:{message_id}</wsa:MessageID>
  </soap:Header>
  <soap:Body>
    <wsd:Probe/>
  </soap:Body>
</soap:Envelope>"""

    def __init__(self, interface: str, timeout: int = 10):
        self.interface = validate_interface(interface)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Send WS-Discovery Probe and collect responses"""
        import uuid

        sock = None
        try:
            sock = create_udp_socket(self.interface, timeout=2.0, multicast_ttl=4)

            # Generate unique message ID
            message_id = str(uuid.uuid4())
            probe_message = self.WSD_PROBE_TEMPLATE.format(message_id=message_id)

            # Send probe
            sendto(
                sock,
                probe_message.encode("utf-8"),
                (self.WSD_MULTICAST_ADDR, self.WSD_PORT),
            )

            # Collect responses
            start_time = time.time()
            while time.time() - start_time < self.timeout:
                try:
                    data, addr = sock.recvfrom(65535)
                    self._handle_response(data.decode("utf-8", errors="ignore"), addr[0])
                except TimeoutError:
                    pass  # No resend - OT safety (single probe is sufficient)
                except OSError as e:
                    logger.debug(f"WS-Discovery recv error: {e}")

            logger.info(f"WS-Discovery found {len(self.discovered_devices)} devices")

        except OSError as e:
            logger.error(f"WS-Discovery socket error: {e}")
        except Exception as e:
            logger.error(f"WS-Discovery error: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except OSError as e:
                    logger.debug(f"sock.close(): {e}")

        return self.discovered_devices

    def _handle_response(self, response: str, ip: str) -> None:
        """Parse WS-Discovery ProbeMatch response"""
        try:
            # Parse XML response
            root = ElementTree.fromstring(response)

            # Extract device info from SOAP body
            wsd_data = {
                "types": [],
                "scopes": [],
                "xaddrs": [],
                "metadata_version": "",
            }

            # Define namespaces
            ns = {
                "soap": "http://www.w3.org/2003/05/soap-envelope",
                "wsa": "http://schemas.xmlsoap.org/ws/2004/08/addressing",
                "wsd": "http://schemas.xmlsoap.org/ws/2005/04/discovery",
            }

            # Find ProbeMatch elements
            for match in root.findall(".//wsd:ProbeMatch", ns):
                # Get Types (device types)
                types_elem = match.find("wsd:Types", ns)
                if types_elem is not None and types_elem.text:
                    wsd_data["types"] = types_elem.text.split()

                # Get Scopes
                scopes_elem = match.find("wsd:Scopes", ns)
                if scopes_elem is not None and scopes_elem.text:
                    wsd_data["scopes"] = scopes_elem.text.split()

                # Get XAddrs (transport addresses)
                xaddrs_elem = match.find("wsd:XAddrs", ns)
                if xaddrs_elem is not None and xaddrs_elem.text:
                    wsd_data["xaddrs"] = xaddrs_elem.text.split()

                # Get MetadataVersion
                version_elem = match.find("wsd:MetadataVersion", ns)
                if version_elem is not None and version_elem.text:
                    wsd_data["metadata_version"] = version_elem.text

            # Classify device type using the type classification system
            device_type, device_description = classify_device_type(wsd_data["types"], "wsd")

            # Check scopes for ONVIF-specific info (overrides generic type)
            name = ""
            for scope in wsd_data["scopes"]:
                if "onvif" in scope.lower() and device_type == "Unknown":
                    device_type = "Camera"
                    device_description = "ONVIF Device"
                if "/name/" in scope.lower():
                    name = scope.split("/name/")[-1]

            # Store classification info in wsd_data
            wsd_data["device_type_classified"] = device_type
            wsd_data["device_type_description"] = device_description

            with self._lock:
                if ip not in self.discovered_devices:
                    device = DiscoveredDevice(
                        ip_addresses=[ip],
                        name=name,
                        device_type=device_type,
                        discovered_by=["ws-discovery"],
                        first_seen=datetime.now().isoformat(),
                        last_seen=datetime.now().isoformat(),
                        wsdiscovery_data=wsd_data,
                    )
                    self.discovered_devices[ip] = device
                else:
                    device = self.discovered_devices[ip]
                    device.wsdiscovery_data = wsd_data
                    if device_type and not device.device_type:
                        device.device_type = device_type
                    device.last_seen = datetime.now().isoformat()
                    if "ws-discovery" not in device.discovered_by:
                        device.discovered_by.append("ws-discovery")

        except ElementTree.ParseError:
            logger.debug(f"Could not parse WS-Discovery response from {ip}")
        except Exception as e:
            logger.debug(f"Error processing WS-Discovery response from {ip}: {e}")
