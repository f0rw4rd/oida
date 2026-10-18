"""Round-2 regression: the first value of every 6LoWPAN Group must be sent.

boofuzz Group renders values[0] only as the default and mutates values[1:], so
a Group that is the sole fuzzable child never transmits its first value.
"""

import pytest
from boofuzz.mutation_context import MutationContext

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols.sixlowpan import MAC154_DATA_HEADER, SixLoWPANFuzzer

pytestmark = pytest.mark.core

# request name -> first Group value that must reach the wire
FIRST = {
    "SixLoWPAN_Baseline": b"\x7a",
    "SixLoWPAN_IPHC_Truncated": b"\x60\x00",
    "SixLoWPAN_NHC_UDP_Underflow": b"\xf3",
    "SixLoWPAN_FRAG1_DispatchOnly": b"\xc0",
    "SixLoWPAN_FRAGN_DispatchOnly": b"\xe0",
    "SixLoWPAN_Frag_Overlap": b"\xc0\x08\xaa\xbb\xe0\x08\xaa\xbb\xffAAAAAAAA",
    "SixLoWPAN_HighBit_ShiftUB": b"\x80",
    "SixLoWPAN_802154_LongAddr_Short": b"\x41\xcc\x01\xcd\xab",
}


def _node(name):
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=17754,
        protocol_type=ProtocolType.UDP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    config.enabled_requests = [name]
    fz = SixLoWPANFuzzer(config=config, connection_factory=MockConnectionFactory())
    return next(n for n in fz.session.nodes.values() if n.name == name)


@pytest.mark.parametrize("name", sorted(FIRST))
def test_first_group_value_is_transmitted(name):
    node = _node(name)
    sent = []
    for muts in node.get_mutations():
        mc = MutationContext()
        mc.mutations = {m.qualified_name: m for m in muts}
        sent.append(node.render(mutation_context=mc))
    body = [f[32:] for f in sent]
    if name == "SixLoWPAN_Baseline":
        prefix = MAC154_DATA_HEADER + FIRST[name] + b"\x33\x3a\x40"
        assert any(b.startswith(prefix) for b in body), name
    else:
        assert any(b.endswith(FIRST[name]) for b in body), name
