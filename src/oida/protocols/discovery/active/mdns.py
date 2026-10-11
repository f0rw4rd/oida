"""mDNS/Bonjour service discovery (MDNSScanner, zeroconf-based)."""

import socket
import struct
import threading
import time
from datetime import datetime
from typing import Dict

from oida.protocols.discovery.model import DiscoveredDevice, MDNS_SERVICE_TYPES
from oida.protocols.discovery.netutil import validate_interface, validate_timeout
from oida.utils.ics_logger import get_module_logger
from oida.utils.lazy_import import lazy_import


_zeroconf = lazy_import("zeroconf", "mDNS")

logger = get_module_logger(__name__)


class MDNSScanner:
    """mDNS/Bonjour/Avahi service discovery (passive)"""

    def __init__(self, interface: str, timeout: int = 30, nxc_logger=None):
        _zeroconf()  # Ensure zeroconf is available

        self.interface = validate_interface(interface)
        self.timeout = validate_timeout(timeout)
        self.discovered_devices: Dict[str, DiscoveredDevice] = {}
        self._zeroconf = None
        self._lock = threading.Lock()
        self.nxc_logger = nxc_logger

    def scan(self) -> Dict[str, DiscoveredDevice]:
        """Perform mDNS discovery"""
        from zeroconf import ServiceBrowser, ServiceListener, Zeroconf

        class MDNSListener(ServiceListener):
            def __init__(self, scanner: "MDNSScanner"):
                self.scanner = scanner

            def add_service(self, zc: Zeroconf, type_: str, name: str) -> None:
                self.scanner._handle_service(zc, type_, name)

            def remove_service(self, zc: Zeroconf, type_: str, name: str) -> None:
                pass

            def update_service(self, zc: Zeroconf, type_: str, name: str) -> None:
                self.scanner._handle_service(zc, type_, name)

        # Create Zeroconf instance bound to specific interface
        from oida.utils import iface_info as _netifaces

        addrs = _netifaces.ifaddresses(self.interface)
        if _netifaces.AF_INET not in addrs:
            logger.warning(f"No IPv4 address on {self.interface}")
            return {}
        iface_ip = addrs[_netifaces.AF_INET][0]["addr"]

        browsers = []
        try:
            self._zeroconf = Zeroconf(interfaces=[iface_ip])
            logger.debug(f"mDNS bound to {self.interface} ({iface_ip})")

            listener = MDNSListener(self)

            # Browse for each service type
            logger.info(f"mDNS browsing {len(MDNS_SERVICE_TYPES)} service types (passive)")
            for service_type in MDNS_SERVICE_TYPES:
                logger.debug(f"  Browsing: {service_type}")
                try:
                    browser = ServiceBrowser(self._zeroconf, service_type, listener)
                    browsers.append(browser)
                except Exception as e:
                    logger.debug(f"Could not browse {service_type}: {e}")

            # Wait for discovery
            time.sleep(self.timeout)

        except OSError as e:
            logger.warning(f"mDNS interface error: {e}")
        except Exception as e:
            logger.warning(f"mDNS discovery error: {e}")
        finally:
            # Cleanup browsers
            for browser in browsers:
                try:
                    browser.cancel()
                except Exception as e:
                    logger.debug(f"mDNS: browser cleanup error: {e}")
            # Cleanup zeroconf
            if self._zeroconf:
                try:
                    self._zeroconf.close()
                except Exception as e:
                    logger.debug(f"mDNS: zeroconf close error: {e}")

        return self.discovered_devices

    def _handle_service(self, zc, service_type: str, name: str) -> None:
        """Handle discovered mDNS service"""
        try:
            info = zc.get_service_info(service_type, name)
            if not info:
                return

            # Extract IP addresses
            addresses = []
            if hasattr(info, "parsed_addresses"):
                addresses = info.parsed_addresses()
            elif hasattr(info, "addresses"):
                for addr in info.addresses:
                    try:
                        addresses.append(socket.inet_ntoa(addr))
                    except (OSError, struct.error) as e:
                        logger.debug(f"mDNS: invalid address format: {e}")

            if not addresses:
                return

            ip_key = addresses[0]

            # Log with NXC logger if available
            def log_success(msg):
                if self.nxc_logger:
                    self.nxc_logger.success(msg)
                else:
                    logger.info(msg)

            hostname = (
                info.server.rstrip(".")
                if hasattr(info, "server") and info.server
                else name.split(".")[0]
            )
            log_success(f"mDNS: {hostname} ({ip_key}:{info.port})")
            log_success(f"  Service: {service_type}")

            # Log interesting TXT properties
            if hasattr(info, "properties") and info.properties:
                for key, value in info.properties.items():
                    if isinstance(key, bytes):
                        key = key.decode("utf-8", errors="ignore")
                    if isinstance(value, bytes):
                        value = value.decode("utf-8", errors="ignore")
                    if (
                        key
                        and value
                        and key.lower()
                        in ("model", "vendor", "product", "manufacturer", "md", "ty", "am")
                    ):
                        log_success(f"  {key}: {value}")

            service_info = {
                "type": service_type,
                "name": name,
                "port": info.port,
                "server": info.server if hasattr(info, "server") else "",
                "properties": {},
            }

            # Extract TXT record properties
            if hasattr(info, "properties") and info.properties:
                for key, value in info.properties.items():
                    if isinstance(key, bytes):
                        key = key.decode("utf-8", errors="ignore")
                    if isinstance(value, bytes):
                        value = value.decode("utf-8", errors="ignore")
                    service_info["properties"][key] = value

            with self._lock:
                if ip_key not in self.discovered_devices:
                    device = DiscoveredDevice(
                        ip_addresses=addresses,
                        name=info.server.rstrip(".") if hasattr(info, "server") else name,
                        discovered_by=["mdns"],
                        first_seen=datetime.now().isoformat(),
                        last_seen=datetime.now().isoformat(),
                        mdns_services=[service_info],
                    )
                    self.discovered_devices[ip_key] = device
                else:
                    device = self.discovered_devices[ip_key]
                    if device.mdns_services is None:
                        device.mdns_services = []
                    device.mdns_services.append(service_info)
                    device.last_seen = datetime.now().isoformat()

        except Exception as e:
            logger.debug(f"Error processing mDNS service {name}: {e}")
