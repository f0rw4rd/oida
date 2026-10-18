"""Regression tests for review findings in oida.fuzz.protocols.dns."""

from unittest.mock import MagicMock

import pytest
from boofuzz.mutation_context import MutationContext

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections.base import MockConnectionFactory
from oida.fuzz.protocols.dns import DNSFuzzer


@pytest.fixture(scope="module")
def requests_by_name():
    cfg = FuzzerConfig(target_ip="192.0.2.10", target_port=53, protocol_type=ProtocolType.UDP)
    fuzzer = DNSFuzzer(cfg, connection_factory=MockConnectionFactory())
    cap = {}
    session = MagicMock()
    session.connect.side_effect = lambda r, *a, **k: cap.__setitem__(r.name, r)
    fuzzer._session = session
    fuzzer._define_protocol()
    return cap


@pytest.mark.parametrize(
    "name,rcode",
    [
        ("DNS_RCODE_BADVERS", 16),
        ("DNS_RCODE_BADCOOKIE", 23),
        ("DNS_RCODE_BADSIG", 16),
        ("DNS_RCODE_BADKEY", 17),
        ("DNS_RCODE_BADTIME", 18),
    ],
)
def test_extended_rcode_split_between_header_and_opt(requests_by_name, name, rcode):
    wire = requests_by_name[name].render()
    hdr_low = int.from_bytes(wire[2:4], "big") & 0xF
    # OPT RR is the last 11 bytes: name, type(2), class(2), ttl(4), rdlen(2)
    opt_ext = wire[-11 + 5]
    assert (opt_ext << 4) | hdr_low == rcode


def test_label_length_prefix_tracks_mutated_label(requests_by_name):
    req = requests_by_name["DNS_A_QUERY"]
    checked = 0
    for muts in req.get_mutations():
        if not muts[0].qualified_name.endswith("label1"):
            continue
        ctx = MutationContext()
        ctx.mutations = {m.qualified_name: m for m in muts}
        wire = req.render(mutation_context=ctx)
        # header(12) + len byte + label + [05 'local' 00 qtype qclass](11)
        label_len = len(wire) - 12 - 1 - 11
        if label_len > 255:
            continue
        assert wire[12] == label_len
        checked += 1
    assert checked > 50
