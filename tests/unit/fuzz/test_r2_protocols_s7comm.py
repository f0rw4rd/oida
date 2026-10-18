"""Round-2 regression: the S7comm `pdu_reference` protocol option.

PROTOCOL_OPTIONS advertised `pdu_reference` ("Starting S7comm PDU reference
number") but no code path ever read it: every request hardcoded its own
fixed PDU-reference literal, so `--protocol-option pdu_reference=N` silently
did nothing on the wire (round-2 finding, s7comm.py line 72).
"""

import struct

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols.s7comm import S7CommFuzzer

pytestmark = pytest.mark.core


def _make_config(**overrides):
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=102,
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


def _build(config):
    return S7CommFuzzer(config=config, connection_factory=MockConnectionFactory())


def _render(fuzzer, name):
    session = fuzzer.session
    for node in session.nodes.values():
        if node.name == name:
            return node.render()
    raise AssertionError(f"request {name} not connected")


def test_pdu_reference_option_changes_rendered_bytes():
    """A non-default pdu_reference must change every request's rendered bytes.

    Before the fix this was a no-op: default and overridden configs rendered
    byte-identical requests because the PDU-reference was a hardcoded Static
    literal, not read from config.get_option("pdu_reference", ...).
    """
    default_fuzzer = _build(_make_config())
    overridden_fuzzer = _build(_make_config(protocol_options={"pdu_reference": 9999}))

    session_default = default_fuzzer.session
    names = {n.name for n in session_default.nodes.values()} - {session_default.root.name}

    assert names, "expected S7comm requests to be connected"

    for name in names:
        default_bytes = _render(default_fuzzer, name)
        overridden_bytes = _render(overridden_fuzzer, name)
        assert default_bytes != overridden_bytes, (
            f"{name}: pdu_reference option had no effect on rendered bytes"
        )


def test_baseline_pdu_reference_matches_option_value():
    """S7Comm_Baseline's PDU-reference word equals the configured option value."""
    fuzzer = _build(_make_config(protocol_options={"pdu_reference": 4242}))
    data = _render(fuzzer, "S7Comm_Baseline")
    # TPKT(4) + COTP(3) + proto(1) + rosctr(1) + redundancy(2) = offset 11 for pdu-ref
    pdu_ref = struct.unpack(">H", data[11:13])[0]
    assert pdu_ref == 4242 & 0xFFFF


def test_pdu_reference_wraps_at_16_bits():
    """A pdu_reference base above 0xFFFF wraps instead of corrupting the frame length."""
    fuzzer = _build(_make_config(protocol_options={"pdu_reference": 0x10000}))
    data = _render(fuzzer, "S7Comm_Baseline")
    pdu_ref = struct.unpack(">H", data[11:13])[0]
    assert pdu_ref == 0
