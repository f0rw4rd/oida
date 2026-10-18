"""Regression tests for snmp_common.build_ber_truncated_length."""

from boofuzz.mutation_context import MutationContext

from oida.fuzz.protocols.snmp_common import build_ber_truncated_length


def _renders(req):
    yield req.render()
    for m in req.mutations(None):
        yield req.render(MutationContext(m))


def test_baseline_is_well_formed_with_configured_community():
    req = build_ber_truncated_length("t", b"\x02\x01\x00", 1, "1.3.6.1.2.1", community="secret")
    d = req.render()
    assert d[0] == 0x30 and d[1] == len(d) - 2
    assert d[2:5] == b"\x02\x01\x00"
    assert d[5:7] == b"\x04\x06" and d[7:13] == b"secret"
    assert d[13] == 0xA0  # PDU tag follows the community


def test_oid_and_value_truncations_are_reachable():
    """Community stays valid while OID / value lengths are under-declared."""
    req = build_ber_truncated_length("t", b"\x02\x01\x00", 1, "1.3.6.1.2.1", community="public")
    oid_short = value_short = False
    for d in _renders(req):
        if d[5:13] != b"\x04\x06public" or d[13] != 0xA0:
            continue  # community desynced or mutated; not the case under test
        k = d.find(b"\x06", 14)
        while k >= 0 and d[k + 2 : k + 4] != b"\x2b\x06":
            k = d.find(b"\x06", k + 1)
        if k >= 0 and d[k + 1] < 6:
            oid_short = True
        v = d.find(b"oida-truncated")
        if v > 1 and d[v - 2] == 0x04 and d[v - 1] < len(b"oida-truncated"):
            value_short = True
    assert oid_short and value_short
