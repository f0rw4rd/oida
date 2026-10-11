"""
IO-Link Protocol Scanner (ifm IoT Core, experimental)

Scans IO-Link masters over the ifm IoT Core HTTP/JSON interface for:
- Master identity (deviceinfo, devicetag/applicationtag)
- Port inventory (gettree on iolinkmaster)
- Connected device identity (vendorid, deviceid, productname, serial)
- Process-data (pdin) samples per connected port

Read-only by design: master configuration and output data are never
touched. Built from the ifm AL1331 operating instructions; not yet
checked against a real master.

CLI examples:
    oida iolink 192.168.1.10                      # full inventory
    oida iolink 192.168.1.10 --device-detail      # include empty ports
"""

from oida.protocols.iolink.cli_runner import iolink

__all__ = ["iolink"]
