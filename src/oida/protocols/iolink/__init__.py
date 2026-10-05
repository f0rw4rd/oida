"""
IO-Link Protocol Scanner

Scans IO-Link masters over their HTTP/JSON engineering interface for:
- Port inventory (count, per-port status)
- Connected device identity (vendor, product, serial)
- Process-data (pdin) samples per connected port

Read-only by design: master configuration and output data are never
touched. Both field dialects are auto-detected (iotcore = ifm IoT Core
POST style, rest = Balluff/Turck GET style).

CLI examples:
    oida iolink 192.168.1.10                      # auto-detect, full inventory
    oida iolink 192.168.1.10 --flavor iotcore     # ifm IoT Core master
    oida iolink 192.168.1.10 --flavor rest --port 1088
"""

from oida.protocols.iolink.cli_runner import iolink

__all__ = ["iolink"]
