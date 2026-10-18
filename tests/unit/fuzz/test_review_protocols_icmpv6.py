"""
Regression tests for icmpv6.py review findings.

ICMPv6_Neighbor_Solicitation / ICMPv6_Redirect / ICMPv6_Parasite_NS all carry
a "target address" field that must identify the device the operator is
actually scanning (RFC 4861 s7.2.3: a Neighbor Solicitation whose target is
not an address the receiver owns is silently ignored). Before the fix, that
field was built from the unrelated `dest_ip` option, which defaults to
"fe80::2" regardless of the configured scan target, so NDP coverage against
a real target_ip was silently null whenever the operator did not also pass
--opt dest_ip=<target>.
"""

import socket

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS
from tests.service_gate import require_service

pytestmark = pytest.mark.core

TARGET = "2001:db8::50"


def _make_config(**overrides):
    config = FuzzerConfig(
        target_ip=TARGET,
        target_port=0,
        protocol_type=ProtocolType.ICMPV6,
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
    fuzzer_class = PROTOCOL_FUZZERS["icmpv6"]
    if fuzzer_class is None:
        require_service("icmpv6 fuzzer not available (optional dependency)")
    return fuzzer_class(config=config, connection_factory=MockConnectionFactory())


def _node(fuzzer, name):
    for node in fuzzer.session.nodes.values():
        if node.name == name:
            return node
    raise AssertionError(f"{name} not found in session nodes")


def test_neighbor_solicitation_targets_configured_target_ip():
    """NS Target_Address must be the scan target, not the dest_ip default."""
    fuzzer = _build(_make_config())

    rendered = bytes(_node(fuzzer, "ICMPv6_Neighbor_Solicitation").render())

    target_address = socket.inet_ntop(socket.AF_INET6, rendered[8:24])
    assert target_address == TARGET


def test_redirect_destination_targets_configured_target_ip():
    """Redirect Destination_Address must be the scan target, not fe80::2."""
    fuzzer = _build(_make_config())

    rendered = bytes(_node(fuzzer, "ICMPv6_Redirect").render())

    destination_address = socket.inet_ntop(socket.AF_INET6, rendered[24:40])
    assert destination_address == TARGET


def test_parasite_ns_targets_configured_target_ip():
    """Parasite_NS Target_Address must be the scan target, not fe80::2."""
    fuzzer = _build(_make_config(attack_mode="parasite"))

    rendered = bytes(_node(fuzzer, "ICMPv6_Parasite_NS").render())

    target_address = socket.inet_ntop(socket.AF_INET6, rendered[8:24])
    assert target_address == TARGET


def test_explicit_dest_ip_option_still_overrides_target_ip():
    """--opt dest_ip=<x> remains an explicit override of the derived default."""
    fuzzer = _build(_make_config(protocol_options={"dest_ip": "ff02::1"}))

    rendered = bytes(_node(fuzzer, "ICMPv6_Neighbor_Solicitation").render())

    target_address = socket.inet_ntop(socket.AF_INET6, rendered[8:24])
    assert target_address == "ff02::1"
