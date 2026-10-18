"""Regression: the ZEP length byte must match the 802.15.4 bytes that follow."""

import pytest
from boofuzz.mutation_context import MutationContext

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols.sixlowpan import SixLoWPANFuzzer

pytestmark = pytest.mark.core

ZEP_LEN_OFFSET = 31
ZEP_HDR_LEN = 32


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


@pytest.mark.parametrize("name", [d.name for d in SixLoWPANFuzzer.get_request_definitions()])
def test_zep_length_matches_frame(name):
    node = _node(name)
    renders = [node.render()]
    for i, m in enumerate(node.mutations(None)):
        if i >= 8:
            break
        renders.append(node.render(MutationContext(m)))
    for r in renders:
        if len(r) - ZEP_HDR_LEN > 255:
            continue
        assert r[ZEP_LEN_OFFSET] == len(r) - ZEP_HDR_LEN, (name, len(r), r[ZEP_LEN_OFFSET])
