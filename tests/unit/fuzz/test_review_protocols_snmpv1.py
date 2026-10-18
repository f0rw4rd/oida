"""Regression tests for review findings in oida.fuzz.protocols.snmpv1."""

from oida.fuzz.core.base_fuzzer import FuzzerConfig
from oida.fuzz.protocols.snmpv1 import SNMPv1Fuzzer


def _probe(options):
    cfg = FuzzerConfig(target_ip="192.0.2.10", target_port=161, protocol_options=options)
    monitor = SNMPv1Fuzzer(cfg).setup_custom_monitors()[0]
    return monitor._build_get()


def test_health_probe_is_v1_with_configured_community():
    pkt = _probe({"community": "secret"})
    # SEQUENCE hdr(2) + INTEGER version 02 01 00 (v1), then OCTET STRING community
    assert pkt[2:5] == b"\x02\x01\x00"
    assert pkt[5:13] == b"\x04\x06secret"


def test_health_probe_defaults_to_public_v1():
    pkt = _probe({})
    assert pkt[2:5] == b"\x02\x01\x00"
    assert b"\x04\x06public" in pkt
