"""Monitor registry for fuzzing framework.

Provides a registry of available monitors with metadata for CLI integration
and dynamic monitor instantiation.
"""

from dataclasses import dataclass
from typing import Dict, Optional, Type, Any

from boofuzz.monitors import BaseMonitor

import logging

from oida.fuzz.monitors.layer2 import MonitorSetupError

logger = logging.getLogger(__name__)


@dataclass
class MonitorInfo:
    """Monitor metadata for registry."""

    name: str  # Short name (e.g., "ping")
    cls: Type[BaseMonitor]  # Monitor class
    default_interval: int  # Default check interval
    default_port: Optional[int] = None  # Default port if applicable


# Global registry
MONITOR_REGISTRY: Dict[str, MonitorInfo] = {}


def register_monitor(
    name: str,
    cls: Type[BaseMonitor],
    default_interval: int = 100,
    default_port: Optional[int] = None,
) -> None:
    """Register a monitor type.

    Args:
        name: Short name for CLI usage (e.g., "ping", "modbus")
        cls: Monitor class that inherits from BaseMonitor
        default_interval: Default check interval (test cases between checks)
        default_port: Default port if the monitor requires one
    """
    MONITOR_REGISTRY[name.lower()] = MonitorInfo(
        name=name.lower(),
        cls=cls,
        default_interval=default_interval,
        default_port=default_port,
    )


def get_monitor(name: str) -> Optional[MonitorInfo]:
    """Get monitor info by name.

    Args:
        name: Monitor name (case-insensitive)

    Returns:
        MonitorInfo if found, None otherwise
    """
    return MONITOR_REGISTRY.get(name.lower())


def get_available_monitors() -> Dict[str, MonitorInfo]:
    """Get all available monitors.

    Returns:
        Dictionary of monitor name -> MonitorInfo
    """
    return MONITOR_REGISTRY.copy()


def create_monitor(
    name: str,
    host: str,
    port: Optional[int] = None,
    interval: Optional[int] = None,
    interface: Optional[str] = None,
    target_mac: Optional[str] = None,
    tls: bool = False,
) -> Optional[BaseMonitor]:
    """Create a monitor instance by name.

    Args:
        name: Monitor name (case-insensitive)
        host: Target host
        port: Target port (uses default if not specified)
        interval: Check interval (uses default if not specified)
        interface: NIC for Layer-2 probe monitors; forwarded only to the
            monitors whose constructor takes it
        target_mac: DUT MAC for Layer-2 probe monitors; forwarded likewise
        tls: The fuzz target speaks TLS; forwarded as use_ssl to the http, ftp
            and smtp monitors so they do not probe a TLS port in plaintext

    Returns:
        Monitor instance if found and created, None otherwise
    """
    info = get_monitor(name)
    if info is None:
        return None

    # Determine port to use
    actual_port = port if port is not None else info.default_port

    # Determine interval to use
    actual_interval = interval if interval is not None else info.default_interval

    # Build constructor arguments based on monitor type
    # Different monitors have different constructor signatures
    try:
        # PingMonitor doesn't take port
        if name.lower() == "ping":
            return info.cls(host=host)

        # SocketHealthMonitor and most others take host and port
        if name.lower() == "socket":
            if actual_port is None:
                return None  # Socket monitor requires port
            return info.cls(host=host, port=actual_port)

        # The agent listens on its own control port, not on the fuzzed
        # service's port; the caller's port is the fuzz target's.
        if name.lower() == "agent":
            return info.cls(host=host, port=info.default_port, check_interval=actual_interval)

        # Needs an operator command the name-based path cannot carry
        if name.lower() == "script":
            logger.warning(
                "Monitor 'script' needs a command and cannot be selected by name; "
                "use --script-monitor-command"
            )
            return None

        if name.lower() == "h2c" and actual_port is None:
            logger.warning("Monitor 'h2c' needs a target port")
            return None

        # Layer-2 probe monitors: need the NIC, not a port
        if name.lower() == "arp":
            return info.cls(host=host, interface=interface, check_interval=actual_interval)

        if name.lower() == "profinet-identify":
            return info.cls(
                interface=interface, target_mac=target_mac, check_interval=actual_interval
            )

        # Protocol-specific monitors with check_interval
        if name.lower() in (
            "modbus",
            "iec104",
            "mms",
            "mqtt",
            "opcua",
            "bacnet",
            "hl7",
            "http",
            "ftp",
            "smtp",
            "dns",
            "dhcp",
            "tftp",
        ):
            monitor_kwargs: Dict[str, Any] = {"host": host, "check_interval": actual_interval}
            if actual_port is not None:
                monitor_kwargs["port"] = actual_port
            if name.lower() in ("http", "ftp", "smtp"):
                monitor_kwargs["use_ssl"] = tls
            return info.cls(**monitor_kwargs)

        # Fallback: try with host and port
        monitor_kwargs = {"host": host}
        if actual_port is not None:
            monitor_kwargs["port"] = actual_port
        return info.cls(**monitor_kwargs)

    except MonitorSetupError as e:
        # The monitor cannot probe (no AF_PACKET, no privileges, bad interface):
        # say why at warning level rather than running without a crash oracle.
        logger.warning(f"Monitor '{name}' cannot be set up: {e}")
        return None
    except Exception as e:
        # registry.py is a module-level factory with no self context, so
        # the stdlib logger stays here - but with a descriptive message
        # so it's useful in debug output instead of just "Operation failed".
        logger.debug(f"Monitor registry: failed to instantiate {info.cls.__name__}: {e}")
        return None


def _init_registry() -> None:
    """Initialize the monitor registry with all available monitors."""
    # Import monitors - use lazy imports to avoid circular dependencies
    from oida.fuzz.monitors.network import PingMonitor, SocketHealthMonitor, H2CSocketMonitor
    from oida.fuzz.monitors.script import ScriptMonitor
    from oida.fuzz.monitors.industrial import (
        ModbusMonitor,
        IEC104Monitor,
        MMSMonitor,
        MQTTMonitor,
        OPCUAMonitor,
        BACnetMonitor,
    )
    from oida.fuzz.monitors.application import (
        HTTPGetMonitor,
        FTPCommandMonitor,
        SMTPCommandMonitor,
        DNSQueryMonitor,
    )
    from oida.fuzz.monitors.infrastructure import DHCPDiscoverMonitor, TFTPReadMonitor
    from oida.fuzz.monitors.medical import HL7Monitor
    from oida.fuzz.monitors.layer2 import ARPProbeMonitor, ProfinetDCPIdentifyMonitor

    # Network monitors
    register_monitor("ping", PingMonitor, 100)
    register_monitor("socket", SocketHealthMonitor, 100)
    # Cleartext HTTP/2 (h2c) preface health probe
    register_monitor("h2c", H2CSocketMonitor, 100)
    # NOTE: ValidCaseMonitor is intentionally NOT registered here. It requires
    # operator-supplied probe (and optional expect) bytes that the name-based
    # create_monitor() factory cannot provide, so registering it would only let
    # callers select "validcase" and then silently get None. The valid-case
    # probe is wired directly from config via
    # BaseFuzzer._create_extra_monitors() (--valid-case / --valid-case-expect).

    # External-script / agent-style health check (needs command=)
    register_monitor("script", ScriptMonitor, 10)

    # On-target oida-fuzzing-agent client (needs host:port[:token]; wired via CLI flag)
    from oida.fuzz.monitors.agent import AgentMonitor

    register_monitor("agent", AgentMonitor, 10, default_port=5555)

    # Industrial protocol monitors
    register_monitor("modbus", ModbusMonitor, 10, default_port=502)
    register_monitor("iec104", IEC104Monitor, 10, default_port=2404)
    register_monitor("mms", MMSMonitor, 10, default_port=102)
    register_monitor("mqtt", MQTTMonitor, 10, default_port=1883)
    register_monitor("opcua", OPCUAMonitor, 10, default_port=4840)
    register_monitor("bacnet", BACnetMonitor, 10, default_port=47808)

    # Application protocol monitors
    register_monitor("http", HTTPGetMonitor, 50, default_port=80)
    register_monitor("ftp", FTPCommandMonitor, 50, default_port=21)
    register_monitor("smtp", SMTPCommandMonitor, 50, default_port=25)
    register_monitor("dns", DNSQueryMonitor, 50, default_port=53)

    # Layer-2 probe monitors (Linux, root/CAP_NET_RAW; need --monitor-interface)
    register_monitor("arp", ARPProbeMonitor, 50)
    register_monitor("profinet-identify", ProfinetDCPIdentifyMonitor, 50)

    # Infrastructure protocol monitors
    register_monitor("dhcp", DHCPDiscoverMonitor, 50, default_port=67)
    register_monitor("tftp", TFTPReadMonitor, 50, default_port=69)

    # Medical protocol monitors
    register_monitor("hl7", HL7Monitor, 20, default_port=2575)


# Initialize registry on module import
_init_registry()


__all__ = [
    "MonitorInfo",
    "MONITOR_REGISTRY",
    "register_monitor",
    "get_monitor",
    "get_available_monitors",
    "create_monitor",
]
