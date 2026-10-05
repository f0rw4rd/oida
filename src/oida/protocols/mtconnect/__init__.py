"""
MTConnect Protocol Scanner

Scans MTConnect agents (the standard data tap for CNC machine tools) for:
- Device model discovery via /probe (devices, components, data items)
- Live data snapshot via /current (part counts, programs, execution state)
- Sample history via /sample (bounded observation window)
- Asset inventory via /assets (tools, fixtures, programs)
- Security findings: unauthenticated production-data exposure, plaintext HTTP

Read-only by protocol design - the agent side has no write surface.

CLI examples:
    oida mtconnect 192.168.1.50                    # probe + current snapshot
    oida mtconnect 192.168.1.50                    # full device model (always)
    oida mtconnect 192.168.1.50 --current          # latest values
    oida mtconnect 192.168.1.50 --sample -n 100    # last 100 observations
    oida mtconnect 192.168.1.50 --assets           # asset inventory
"""

from oida.protocols.mtconnect.cli_runner import mtconnect

__all__ = ["mtconnect"]
