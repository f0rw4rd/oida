"""UPnP/SSDP device discovery (SSDPScanner, socket-based M-SEARCH)."""

import threading
import time
from datetime import datetime
from typing import Any, Dict, Optional
from urllib.parse import urlparse

try:
    from defusedxml import ElementTree  # Protect against XML bomb / XXE
except ImportError as _ssdp_xml_err:  # pragma: no cover - release-checked dep
    raise ImportError(
        "SSDP/UPnP parsing requires defusedxml to protect against XXE and XML-bomb "
        "attacks on untrusted UPnP device descriptions. Install with: "
        "pip install oida-ics[discovery]"
    ) from _ssdp_xml_err

from oida.protocols.discovery.model import DiscoveredDevice, classify_device_type
from oida.protocols.discovery.netutil import (
    SSDP_MULTICAST_ADDR,
    SSDP_PORT,
    SSDP_MX,
    create_udp_socket,
    validate_interface,
    validate_timeout,
)
from oida.utils.rate_limiter import sendto
from oida.utils.ics_logger import get_module_logger


logger = get_module_logger(__name__)


class SSDPScanner:
    """SSDP/UPnP device discovery"""

    def __init__(self, interface: str, timeout: int = 30, active: bool = False, nxc_logger=None):
        self.interface = validate_interface(interface)
        self.timeout = validate_timeout(timeout)
        self.active = active  # If True, send M-SEARCH; if False, just listen
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._lock = threading.Lock()
        self.nxc_logger = nxc_logger

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Perform SSDP discovery"""
        sock = None
        try:
            sock = create_udp_socket(self.interface, timeout=2.0, multicast_ttl=2)

            # M-SEARCH request (only in active mode)
            if self.active:
                msearch = (
                    "M-SEARCH * HTTP/1.1\r\n"
                    f"HOST: {SSDP_MULTICAST_ADDR}:{SSDP_PORT}\r\n"
                    'MAN: "ssdp:discover"\r\n'
                    f"MX: {SSDP_MX}\r\n"
                    "ST: ssdp:all\r\n"
                    "\r\n"
                )
                sendto(sock, msearch.encode(), (SSDP_MULTICAST_ADDR, SSDP_PORT))

            # Collect responses
            start_time = time.time()
            while time.time() - start_time < self.timeout:
                try:
                    data, addr = sock.recvfrom(4096)
                    self._handle_response(data.decode("utf-8", errors="ignore"), addr[0])
                except TimeoutError:
                    pass  # No resend - OT safety (single M-SEARCH is sufficient)
                except OSError as e:
                    logger.debug(f"SSDP receive error: {e}")

        except OSError as e:
            logger.error(f"SSDP socket error: {e}")
        except Exception as e:
            logger.error(f"SSDP discovery error: {e}")
        finally:
            if sock:
                try:
                    sock.close()
                except OSError as e:
                    logger.debug(f"sock.close(): {e}")

        return self.discovered_devices

    def _handle_response(self, response: str, ip: str) -> None:
        """Handle SSDP response"""
        try:
            headers = {}
            lines = response.split("\r\n")

            for line in lines[1:]:
                if ":" in line:
                    key, value = line.split(":", 1)
                    headers[key.strip().upper()] = value.strip()

            location = headers.get("LOCATION", "")
            server = headers.get("SERVER", "")
            usn = headers.get("USN", "")
            st = headers.get("ST", "")

            ssdp_data = {
                "location": location,
                "server": server,
                "usn": usn,
                "search_target": st,
                "headers": headers,
            }

            # Try to fetch device description if location is available
            if location and location.startswith("http"):
                device_info = self._fetch_device_description(location)
                if device_info:
                    ssdp_data.update(device_info)

            # Log with NXC logger if available
            def log_success(msg):
                if self.nxc_logger:
                    self.nxc_logger.success(msg)
                else:
                    logger.info(msg)

            friendly_name = ssdp_data.get("friendly_name", "")
            model = ssdp_data.get("model_name", "")
            manufacturer = ssdp_data.get("manufacturer", "")

            if friendly_name or model:
                log_success(f"SSDP: {ip} - {friendly_name or model}")
            else:
                log_success(f"SSDP: {ip} - {st or server or 'UPnP device'}")

            if manufacturer:
                log_success(f"  Manufacturer: {manufacturer}")
            if model and friendly_name:
                log_success(f"  Model: {model}")
            if server:
                log_success(f"  Server: {server}")

            with self._lock:
                if ip not in self.discovered_devices:
                    device = DiscoveredDevice(
                        ip_addresses=[ip],
                        name=ssdp_data.get("friendly_name", ""),
                        manufacturer=ssdp_data.get("manufacturer", ""),
                        model=ssdp_data.get("model_name", ""),
                        description=ssdp_data.get("model_description", ""),
                        device_type=ssdp_data.get("device_type", ""),
                        discovered_by=["ssdp"],
                        first_seen=datetime.now().isoformat(),
                        last_seen=datetime.now().isoformat(),
                        ssdp_data=ssdp_data,
                    )
                    self.discovered_devices[ip] = device
                else:
                    device = self.discovered_devices[ip]
                    device.ssdp_data = ssdp_data
                    device.last_seen = datetime.now().isoformat()
                    if "ssdp" not in device.discovered_by:
                        device.discovered_by.append("ssdp")

        except Exception as e:
            logger.debug(f"Error processing SSDP response from {ip}: {e}")

    def _fetch_device_description(self, location: str) -> Optional[Dict[str, Any]]:
        """Fetch UPnP device description XML.

        SSRF note: ``location`` comes from SSDP LOCATION headers which by
        design point to *local-network* devices (SSDP is LAN-only multicast).
        Blocking private/link-local IPs here would break the core discovery
        functionality. Instead we restrict the scheme to HTTP(S) and cap the
        response size so a rogue device cannot cause resource exhaustion.
        """
        try:
            import urllib.request

            parsed = urlparse(location)
            if parsed.scheme not in ("http", "https"):
                logger.debug(f"Skipping non-HTTP URL: {location}")
                return None

            if not parsed.hostname:
                logger.debug(f"Skipping URL without hostname: {location}")
                return None

            with urllib.request.urlopen(location, timeout=3) as response:  # nosec B310
                # Cap response to 1 MB to prevent resource exhaustion from rogue devices
                xml_data = response.read(1_048_576)
                return self._parse_device_xml(xml_data)
        except Exception as e:
            logger.debug(f"Could not fetch device description from {location}: {e}")
            return None

    def _parse_device_xml(self, xml_data: bytes) -> Dict[str, Any]:
        """Parse UPnP device description XML"""
        try:
            root = ElementTree.fromstring(xml_data)
            device_info = {}

            for prefix in ["{urn:schemas-upnp-org:device-1-0}", ""]:
                device = root.find(f".//{prefix}device")
                if device is not None:
                    fields = [
                        ("friendlyName", "friendly_name"),
                        ("manufacturer", "manufacturer"),
                        ("modelName", "model_name"),
                        ("modelDescription", "model_description"),
                        ("modelNumber", "model_number"),
                        ("serialNumber", "serial_number"),
                        ("deviceType", "device_type_raw"),
                        ("UDN", "udn"),
                    ]

                    for xml_field, dict_key in fields:
                        elem = device.find(f"{prefix}{xml_field}")
                        if elem is not None and elem.text:
                            device_info[dict_key] = elem.text

                    # Classify device type from raw URN
                    if "device_type_raw" in device_info:
                        device_type, description = classify_device_type(
                            [device_info["device_type_raw"]], "ssdp"
                        )
                        device_info["device_type"] = device_type
                        device_info["device_type_description"] = description
                    break

            return device_info

        except Exception as e:
            logger.debug(f"Error parsing device XML: {e}")
            return {}
