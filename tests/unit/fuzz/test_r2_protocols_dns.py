"""Round-2 regression tests for the DNS fuzzer."""

from unittest.mock import MagicMock

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections.base import MockConnectionFactory
from oida.fuzz.protocols.dns import DNSFuzzer

pytestmark = pytest.mark.core

UPDATES = {
    "DNS_UPDATE_ADD_RECORD",
    "DNS_UPDATE_DELETE_RECORD",
    "DNS_UPDATE_WITH_PREREQ",
    "DNS_UPDATE_MALFORMED",
}


def _capture(**options):
    cfg = FuzzerConfig(target_ip="192.0.2.10", target_port=53, protocol_type=ProtocolType.UDP)
    cfg.log_session = False
    cfg.console_output = False
    cfg.protocol_options = dict(options)
    f = DNSFuzzer(cfg, connection_factory=MockConnectionFactory())
    cap = {}
    s = MagicMock()
    s.connect.side_effect = lambda r, *a, **k: cap.__setitem__(r.name, r)
    f._session = s
    f._define_protocol()
    return cap


def test_ecs_option_truncates_address_to_prefix():
    wire = _capture()["DNS_EDNS0_OPTIONS"].render()
    # OPT RDATA tail: code 8, len 7, family 1, /24, scope 0, 3 address octets
    assert wire.endswith(bytes.fromhex("0008000700011800c0a801"))
    # RDLENGTH covers exactly the 11-byte option
    assert wire[-13:-11] == b"\x00\x0b"


def test_domain_overflow_qname_is_length_prefixed():
    wire = _capture()["DNS_Domain_Overflow"].render()[12:]
    assert wire == b"\x0aoida.local\x00\x00\x01\x00\x01"


def test_update_requests_gated_by_enable_write():
    assert not UPDATES & set(_capture())


def test_update_requests_connected_with_enable_write():
    assert UPDATES <= set(_capture(enable_write=True))
