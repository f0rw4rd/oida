"""Round-2 regression tests for the SNMPv1 fuzzer."""

from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.protocols.snmpv1 import SNMPv1Fuzzer


def _render(name):
    cfg = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=161,
        protocol="snmpv1",
        web_interface=False,
        log_session=False,
        console_output=False,
    )
    f = SNMPv1Fuzzer(cfg)
    for n in f.session.nodes.values():
        if n.name == name:
            return n.render()
    raise AssertionError(name)


def test_community_256_uses_ber_long_form_length():
    b = _render("SNMP_Community_256Bytes")
    # 30 82 LL LL | 02 01 00 | 04 82 01 00 | 'A'*256
    assert b[7:11] == b"\x04\x82\x01\x00"
    assert b[11:267] == b"A" * 256
    assert b[267] == 0xA0
    assert int.from_bytes(b[2:4], "big") == len(b) - 4
