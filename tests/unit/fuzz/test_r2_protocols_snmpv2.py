"""Round-2 regression tests for the SNMPv2c fuzzer BER framing."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from test_snmp_ber_structured import _all_renders, _connected_requests  # noqa: E402

from oida.fuzz.protocols.snmpv2 import SNMPv2cFuzzer  # noqa: E402


def _read_len(b, i):
    o = b[i]
    if o < 0x80:
        return o, i + 1
    n = o & 0x7F
    if n == 0 or i + 1 + n > len(b):
        return None, i + 1
    return int.from_bytes(b[i + 1 : i + 1 + n], "big"), i + 1 + n


def test_community_length_is_valid_ber():
    """A 128..255 byte community must use long-form BER, not a raw 0x80+ octet."""
    reqs = _connected_requests(SNMPv2cFuzzer)
    bad = 0
    checked = 0
    for b in _all_renders(reqs["SNMPv2c_GetBulkRequest"]):
        if b[0] != 0x30:
            continue
        _, i = _read_len(b, 1)
        if b[i : i + 4] != b"\x02\x01\x01\x04":
            continue
        checked += 1
        length, _ = _read_len(b, i + 4)
        if length is None:
            bad += 1
    assert checked > 100
    assert bad == 0
