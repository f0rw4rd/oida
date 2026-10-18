"""Round-2 regressions for the TCP fuzzer: option word padding and MPTCP layout."""

import pytest

from tests.service_gate import require_import

require_import("boofuzz")

from oida.fuzz.core.config import FuzzerConfig, ProtocolType  # noqa: E402
from oida.fuzz.core.connections import MockConnectionFactory  # noqa: E402
from oida.fuzz.protocols import PROTOCOL_FUZZERS  # noqa: E402

# Requests that deliberately lie about Data_Offset.
_DELIBERATE = {
    "TCP_Incorrect_Data_Offset",
    "TCP_CVE_2021_31401_Header_Overflow",
    "TCP_Options_Parsing_Overflow",
    "TCP_Length_Underflow_Pattern",
}


@pytest.fixture(scope="module")
def nodes():
    config = FuzzerConfig(
        target_ip="127.0.0.1", target_port=0, protocol_type=ProtocolType.RAW, enumerate=False
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    fuzzer = PROTOCOL_FUZZERS["tcp"](config=config, connection_factory=MockConnectionFactory())
    return {n.name: n for n in fuzzer.session.nodes.values() if hasattr(n, "render")}


def test_no_request_declares_more_header_than_it_sends(nodes):
    bad = []
    for name, node in nodes.items():
        if name in _DELIBERATE:
            continue
        wire = node.render()
        if len(wire) >= 13 and (wire[12] >> 4) * 4 > len(wire):
            bad.append((name, len(wire), (wire[12] >> 4) * 4))
    assert not bad


@pytest.mark.parametrize("name", ["TCP_SYN", "TCP_SYN_ACK", "TCP_ECN_Setup", "TCP_Data"])
def test_handshake_options_fit_declared_header(nodes, name):
    wire = nodes[name].render()
    assert (wire[12] >> 4) * 4 <= len(wire)


def test_mptcp_option_layout(nodes):
    wire = nodes["TCP_MPTCP"].render()
    doff = (wire[12] >> 4) * 4
    assert doff <= len(wire)
    opts = wire[20:doff]
    assert opts[0] == 30
    # Length byte is the whole option: kind + length + subtype + body.
    body = 8 + 4 + 1  # key, token, flags (address id is empty by default)
    assert opts[1] == 2 + 1 + body
    assert opts[2] == 0  # subtype/version byte
