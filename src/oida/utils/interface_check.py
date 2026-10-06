"""
Layer-2 capture-interface validation, one path for the whole fleet.

Every layer-2 runner (ethercat, goose, profinet, discovery, ...) validates
its ``--interface`` target before opening a socket. Before this module each
rolled its own check with its own message and its own connect-failure
cause, so the same condition (interface does not exist) reported four
different ways (GH issue #73).

The check is kernel-level: ``socket.if_nametoindex`` needs no privileges
and fails for any name the kernel does not know, which makes it stricter
and cheaper than listing interfaces through scapy/psutil. The Available
list in the error message is best-effort decoration (psutil when the
discovery extra is installed, stdlib fallback otherwise) - the verdict
never depends on it.
"""

import socket
from typing import Tuple


def validate_capture_interface(name: str) -> Tuple[bool, str]:
    """Check that ``name`` is a network interface the kernel knows.

    Returns ``(True, "")`` when the interface exists, ``(False, message)``
    otherwise. The message is a single actionable line, suitable both for
    ``logger.fail`` and as the ``detail`` of a ``record_connect_failure``
    call with the ``interface`` cause.
    """
    if not name or not isinstance(name, str):
        return False, "no interface given (pass one as the target or --interface)"
    try:
        socket.if_nametoindex(name)
        return True, ""
    except OSError:
        available = _available_interfaces()
        if available:
            return (
                False,
                f"interface '{name}' not found. Available: {', '.join(available[:8])}",
            )
        return False, f"interface '{name}' not found"
    except (AttributeError, ValueError):
        # if_nametoindex missing (non-Linux without the wrapper) or the name
        # contains a NUL/embedded slash: no kernel answer either way.
        return False, f"interface '{name}' could not be validated"


def _available_interfaces() -> list:
    """Best-effort interface list for the error message; never raises."""
    try:
        from oida.utils.iface_info import interfaces

        return [i for i in interfaces() if not i.startswith("veth")]
    except Exception:
        # psutil absent or failed - the verdict came from the kernel; the
        # Available list is optional decoration.
        try:
            return sorted(socket.if_nameindex.keys()) if hasattr(socket, "if_nameindex") else []
        except Exception:
            return []
