"""
Cross-platform network interface information via psutil.

Drop-in replacement for the netifaces API used across the codebase.
psutil ships cp37-abi3 wheels for Windows/Linux/macOS so no compilation needed.

psutil is a discovery-extra dependency, not a core one: the module must stay
importable on a bare ``pip install oida-ics`` (fleet smoke-import contract),
so psutil is resolved at call time and every accessor raises a DependencyError
with the install hint instead of an import-time ModuleNotFoundError.
"""

import socket
from types import ModuleType
from typing import Any

from oida.utils.lazy_import import lazy_import

_psutil = lazy_import("psutil", "discovery", install_hint="pip install oida-ics[discovery]")


def _ps() -> ModuleType:
    """Resolve psutil per call (raises DependencyError with hint when absent)."""
    ps: ModuleType = _psutil()
    return ps


AF_INET = socket.AF_INET
AF_INET6 = socket.AF_INET6


def __getattr__(name: str) -> Any:
    # psutil attributes (AF_LINK today) resolved on first access so the module
    # imports without psutil; callers keep the `iface_info.AF_LINK` shape.
    if name in ("AF_LINK",):
        return getattr(_ps(), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def interfaces() -> list:
    return list(_ps().net_if_addrs().keys())


def ifaddresses(iface: str) -> dict:
    """Return address info keyed by address family, matching the netifaces shape.

    Each value is a list of dicts with 'addr', optionally 'netmask'/'broadcast'.
    """
    result: dict = {}
    for addr in _ps().net_if_addrs().get(iface, []):
        entry: dict = {"addr": addr.address}
        if addr.netmask:
            entry["netmask"] = addr.netmask
        if addr.broadcast:
            entry["broadcast"] = addr.broadcast
        result.setdefault(addr.family, []).append(entry)
    return result
