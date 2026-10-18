"""Regression test for the CAN fuzzer's missing socketcand handshake prefix.

socketcand only parses "< send ... >" (and "< add ... >") once a connection
has already done "< open <bus> >" then "< rawmode >" on that same TCP
connection (see can.py's module docstring and CAN_Baseline). Before the fix,
_define_protocol() wired J1939_TPDT_SeqNum_Underflow, J1939_TPCM_Size_Lie,
CAN_ID_Boundary, CAN_DLC_Boundary and CAN_SocketCAND_Malformed_Command each
with the single-argument `self.session.connect(<request>)`, which attaches
the request directly to session.root. A fresh test-case connection for any
of those then sends a bare "< send ... >" with no preceding open/rawmode, so
a real socketcand daemon (tracking per-connection state) never forwards the
frame to the J1939 TP reassembly code the requests target.

These tests inspect the boofuzz session graph boofuzz actually walks per
test case (no live socketcand, no session.fuzz() timing): the fix means
CAN_Baseline must be an ancestor of every send-based request, with the one
request whose own payload *is* the "< open ... >" command exempt.
"""

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols.can import CANFuzzer

pytestmark = pytest.mark.core

# Every request that renders a bare "< send ... >" and therefore needs the
# open+rawmode handshake replayed ahead of it on the same connection.
SEND_BASED_REQUESTS = [
    "CAN_SocketCAND_Malformed_Command",
    "J1939_TPDT_SeqNum_Underflow",
    "J1939_TPCM_Size_Lie",
    "CAN_ID_Boundary",
    "CAN_DLC_Boundary",
]


def _make_config(**overrides):
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=29536,
        protocol_type=ProtocolType.TCP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    for key, value in overrides.items():
        setattr(config, key, value)
    return config


def _build(**enabled_overrides):
    config = _make_config(**enabled_overrides)
    return CANFuzzer(config=config, connection_factory=MockConnectionFactory())


def _path_from_root(session, node_name):
    """Names of every node on the (only) root -> node_name path, root last-first
    reversed to read start-to-end, or raises if the node is unreachable."""
    node = session.find_node("name", node_name)
    assert node is not None, f"{node_name} is not connected to the session at all"

    names = [node.name]
    current = node
    while current.id != session.root.id:
        incoming = session.edges_to(current.id)
        assert incoming, (
            f"{current.name} has no incoming edge: it is disconnected from "
            f"session.root and boofuzz will never transmit it"
        )
        current = session.nodes[incoming[0].src]
        names.append(current.name)
    return list(reversed(names))


@pytest.mark.parametrize("name", SEND_BASED_REQUESTS)
def test_send_based_request_is_preceded_by_baseline_handshake(name):
    """Enabling only this one request must still route it through the
    CAN_Baseline open+rawmode node, so the per-test-case path boofuzz
    transmits always replays the handshake before the "< send ... >"."""
    fuzzer = _build(enabled_requests=[name])
    path = _path_from_root(fuzzer.session, name)

    assert "CAN_Baseline" in path, (
        f"{name} is reachable from root without going through CAN_Baseline; "
        f"its bare '< send ... >' will hit socketcand before any "
        f"'< open ... >' / '< rawmode >' on the same connection. path={path}"
    )
    # CAN_Baseline must come strictly before the request under test.
    assert path.index("CAN_Baseline") < path.index(name)


def test_busname_overflow_needs_no_prior_handshake():
    """CAN_SocketCAND_BusName_Overflow's own payload *is* the '< open ... >'
    command, so (unlike the send-based requests) it is not required to be
    chained behind a separate baseline handshake."""
    fuzzer = _build(enabled_requests=["CAN_SocketCAND_BusName_Overflow"])
    path = _path_from_root(fuzzer.session, "CAN_SocketCAND_BusName_Overflow")
    assert path == ["__ROOT_NODE__", "CAN_SocketCAND_BusName_Overflow"]


def test_disabling_baseline_does_not_strand_the_send_based_requests():
    """--disable CAN_Baseline must not silently break the five send-based
    requests that still need its handshake replayed ahead of them."""
    fuzzer = _build(disabled_requests=["CAN_Baseline"])
    for name in SEND_BASED_REQUESTS:
        path = _path_from_root(fuzzer.session, name)
        assert "CAN_Baseline" in path
