"""
Regression tests for daytime.py review findings.

boofuzz only transmits mutation test cases, and Group drops values[0] from its
mutations (it becomes the default). Before the fix, Empty_Request/Simple_Request
had no mutations at all (nothing was sent) and every Group request silently
skipped its first payload (the empty datagram, the NUL run, "GET TIME", ...).
"""

import pytest
from boofuzz.mutation_context import MutationContext

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS

pytestmark = pytest.mark.core


def _build(**options):
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=13,
        protocol_type=ProtocolType.TCP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    config.protocol_options = dict(options)
    return PROTOCOL_FUZZERS["daytime"](config=config, connection_factory=MockConnectionFactory())


def _node(fuzzer, name):
    for node in fuzzer.session.nodes.values():
        if node.name == name:
            return node
    raise AssertionError(f"{name} not found in session nodes")


def _sent_payloads(node):
    """Every payload boofuzz would transmit for this request (one per mutation)."""
    out = []
    for ctx in node.get_mutations():
        out.append(node.render(mutation_context=MutationContext(mutations=ctx)))
    return out


def test_empty_request_is_transmitted():
    fuzzer = _build()
    assert _sent_payloads(_node(fuzzer, "Empty_Request")) == [b""]


def test_simple_request_is_transmitted():
    fuzzer = _build(send_requests=True)
    assert _sent_payloads(_node(fuzzer, "Simple_Request")) == [b"\r\n"]


def test_quick_coverage_sends_empty_first_value():
    fuzzer = _build()
    sent = _sent_payloads(_node(fuzzer, "Quick_Coverage"))
    assert sent[0] == b""
    assert len(sent) == 8


def test_group_requests_send_every_listed_value():
    fuzzer = _build()
    assert b"\x00" * 256 + b"\r\n" in _sent_payloads(_node(fuzzer, "Binary_Crash"))
    assert b"\x00\r\n" in _sent_payloads(_node(fuzzer, "Boundary_Values"))
    assert b"%s%s%s%s%s%s%s%s\r\n" in _sent_payloads(_node(fuzzer, "Format_Strings"))
    assert b"GET TIME\r\n" in _sent_payloads(_node(fuzzer, "Protocol_Commands"))
    assert "时间".encode("utf-8") + b"\r\n" in _sent_payloads(_node(fuzzer, "Unicode_Request"))


def test_udp_requests_send_first_value():
    fuzzer = _build(use_udp=True)
    assert b"" in _sent_payloads(_node(fuzzer, "UDP_MTU_Boundary"))
    assert b"O" * 2048 in _sent_payloads(_node(fuzzer, "UDP_Oversized"))
