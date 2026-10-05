"""
Omron FINS protocol module.

Read-only scanner for Omron CS/CJ/CP/NX PLCs over FINS/UDP (default) or
FINS/TCP: CPU model and version (0501 controller data read), run status
and mode (0601 controller status read), and bounded memory-area reads
(0101) from DM/CIO/W/H/A/EM. No write path; no third-party dependency
(pure stdlib socket).

Usage:
    oida fins 10.0.0.9                       # CPU model + status + default reads
    oida fins 10.0.0.9 --transport tcp       # FINS/TCP (node handshake)
    oida fins 10.0.0.9 --read-words DM:100:10
    oida fins 10.0.0.9 --read-bits CIO:0:0:16
"""

from oida.protocols.fins.cli_runner import fins

__all__ = ["fins"]
