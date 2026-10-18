"""Default render of the SACK / edge-option requests must match Data_Offset."""

import pytest

from tests.service_gate import require_import

require_import("boofuzz")

from oida.fuzz.core.config import FuzzerConfig, ProtocolType  # noqa: E402
from oida.fuzz.core.connections import MockConnectionFactory  # noqa: E402
from oida.fuzz.protocols import PROTOCOL_FUZZERS  # noqa: E402


def _node(name):
    config = FuzzerConfig(
        target_ip="127.0.0.1", target_port=0, protocol_type=ProtocolType.RAW, enumerate=False
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    fuzzer = PROTOCOL_FUZZERS["tcp"](config=config, connection_factory=MockConnectionFactory())
    return next(n for n in fuzzer.session.nodes.values() if n.name == name)


@pytest.mark.parametrize("name", ["TCP_SACK", "TCP_Options_Edge_Cases"])
def test_data_offset_matches_sent_length(name):
    wire = _node(name).render()
    assert (wire[12] >> 4) * 4 == len(wire)
    assert len(wire) % 4 == 0
