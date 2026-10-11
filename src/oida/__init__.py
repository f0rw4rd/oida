#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
OIDA: OT/ICS Discovery & Assessment

A comprehensive framework for security testing of Industrial Control Systems (ICS),
OT networks, and SCADA protocols including Modbus, OPC UA, EtherCAT, IEC 104, KNX, and more.

This package provides both standalone utilities and network-focused modules
for penetration testing and security assessment of industrial networks.

Protocol scanners are loaded lazily to avoid importing heavy dependencies
(like c104 for IEC104) at package initialization time.
"""

import os

# Suppress c104 buffered mode warning before any protocol imports
os.environ.setdefault("PYTHONUNBUFFERED", "1")

__version__ = "1.0.6"
__author__ = "f0rw4rd"
__email__ = "https://getoida.dev/contact"
__license__ = "AGPL-3.0-or-later"
__url__ = "https://github.com/f0rw4rd/oida"

# Re-exported base utilities, resolved lazily (PEP 562). Importing any
# ``oida.*`` submodule runs this file first, and these pull in third-party
# deps (termcolor via ics_logger). The stdlib-only mock manager
# (``oida.mocks.manager``, run from a fresh clone via ``services.py``) must
# import without them, so nothing non-stdlib may load at package import.
_LAZY_EXPORTS = {
    "BaseScanner": "oida.utils.base_scanner",
    "NetworkScanner": "oida.utils.base_scanner",
    "SerialScanner": "oida.utils.base_scanner",
    "ConnectionHelper": "oida.utils.protocol_helpers",
    "ProtocolParser": "oida.utils.protocol_helpers",
    "DataFormatter": "oida.utils.protocol_helpers",
    "SecurityAnalyzer": "oida.utils.protocol_helpers",
}


def __getattr__(name):
    module = _LAZY_EXPORTS.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    import importlib

    value = getattr(importlib.import_module(module), name)
    globals()[name] = value
    return value


__all__ = [
    # Version info
    "__version__",
    "__author__",
    "__email__",
    "__license__",
    "__url__",
    # Base classes
    "BaseScanner",
    "NetworkScanner",
    "SerialScanner",
    # Utilities
    "ConnectionHelper",
    "ProtocolParser",
    "DataFormatter",
    "SecurityAnalyzer",
]
