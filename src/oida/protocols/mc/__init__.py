"""
Mitsubishi MC/MELSEC protocol module.

Scanner for Mitsubishi Q/L/QnA/iQ-R/iQ-L PLCs over the MC protocol
(3E binary frame via pymcprotocol). Read-only by default: CPU type/code
identity and batch device reads (D/M/W/B words and bits). Remote
operations (run/stop/pause/reset/latchclear/lock/unlock) are state-change
actions and require --confirm.

Usage:
    oida mc 10.0.0.2                          # CPU identity
    oida mc 10.0.0.2 --read-words D100:10     # batch word read
    oida mc 10.0.0.2 --read-bits M0:16        # batch bit read
    oida mc 10.0.0.2 --plc-type iQ-R          # 3E frame dialect
    oida mc 10.0.0.2 --remote-stop --confirm  # gated state change
"""

from oida.protocols.mc.cli_runner import mc

__all__ = ["mc"]
