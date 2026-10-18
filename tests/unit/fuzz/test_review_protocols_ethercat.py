"""Review regressions for the EtherCAT fuzzer."""

import pytest
from tests.unit.fuzz.test_ethercat_fuzzer import _build, _make_config, _node

pytestmark = pytest.mark.core

# 14 Ethernet + 2 EtherCAT header + 10 datagram header
_MBX_OFFSET = 26


def test_mailbox_overflow_header_has_coe_type_in_type_byte():
    """Mailbox byte 4 is Channel/Prio, byte 5 low nibble is Type (3 = CoE)."""
    frame = _node(_build(_make_config()), "EtherCAT_Mailbox_Length_Overflow").render()
    mbx = frame[_MBX_OFFSET:]
    assert mbx[4] == 0x00, "channel/priority byte must not carry the CoE type"
    assert mbx[5] & 0x0F == 0x03, "mailbox Type nibble must be CoE (3)"
