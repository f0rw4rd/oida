"""Regression test: PN-DCP Get/Set requests must address the target, not multicast.

Get/Set (ServiceID 3/4, FrameID 0xFEFD) are unicast PN-DCP services. The
fuzzer used to send every request, Get/Set included, to the Identify
multicast MAC (01:0e:cf:00:00:00) because dst_mac was the only addressing
knob and defaulted to that multicast group. A compliant stack ignores
Get/Set frames addressed to a multicast group it has not joined for that
purpose, so the configured target_ip was never actually exercised by the
BlockLength_Lie, Set_NameOfStation_Overflow, Option_Suboption_Boundary and
Block_ZeroLen_Loop requests, while the Identify-class requests fan out to
every PROFINET device on the segment instead of just the named target.

The fix resolves a separate unicast target_mac (ARP cache against
target_ip, falling back to broadcast) and uses it for the four Get/Set
requests, leaving the genuinely-multicast Identify requests untouched.
"""

from unittest.mock import patch

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols.profinet import ProfinetDCPFuzzer

pytestmark = pytest.mark.core

GETSET_REQUESTS = [
    "ProfinetDCP_BlockLength_Lie",
    "ProfinetDCP_Set_NameOfStation_Overflow",
    "ProfinetDCP_Option_Suboption_Boundary",
    "ProfinetDCP_Block_ZeroLen_Loop",
]

IDENTIFY_REQUESTS = [
    "ProfinetDCP_Baseline",
    "ProfinetDCP_DataLength_Overflow",
    "ProfinetDCP_FrameID_Boundary",
]

ARP_LOOKUP = "oida.fuzz.protocols.profinet.get_arp_cache_as_ip_to_mac"


def _make_config(**overrides):
    config = FuzzerConfig(
        target_ip="192.0.2.1",
        target_port=0,
        protocol_type=ProtocolType.RAW,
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
    return ProfinetDCPFuzzer(config=config, connection_factory=MockConnectionFactory())


def _node(fuzzer, node_name):
    for node in fuzzer.session.nodes.values():
        if node.name == node_name:
            return node
    raise AssertionError(f"node {node_name!r} not connected")


def _dst_mac(fuzzer, node_name):
    rendered = _node(fuzzer, node_name).render()
    return rendered[0:6].hex()


@pytest.mark.parametrize("name", GETSET_REQUESTS)
def test_getset_requests_are_not_sent_to_identify_multicast(name):
    """Get/Set frames must not go to the Identify multicast MAC by default."""
    with patch(ARP_LOOKUP, return_value={"192.0.2.1": "aa:bb:cc:dd:ee:ff"}):
        fuzzer = _build(_make_config())
    assert _dst_mac(fuzzer, name) != "010ecf000000"


@pytest.mark.parametrize("name", GETSET_REQUESTS)
def test_getset_requests_use_resolved_arp_mac(name):
    """When the target has an ARP entry, Get/Set frames are addressed to it."""
    with patch(ARP_LOOKUP, return_value={"192.0.2.1": "aa:bb:cc:dd:ee:ff"}):
        fuzzer = _build(_make_config())
    assert _dst_mac(fuzzer, name) == "aabbccddeeff"


@pytest.mark.parametrize("name", GETSET_REQUESTS)
def test_getset_requests_fall_back_to_broadcast_without_arp_entry(name):
    """No ARP entry for the target -> broadcast, never the multicast group."""
    with patch(ARP_LOOKUP, return_value={}):
        fuzzer = _build(_make_config())
    assert _dst_mac(fuzzer, name) == "ffffffffffff"


@pytest.mark.parametrize("name", IDENTIFY_REQUESTS)
def test_identify_requests_still_use_multicast_by_default(name):
    """Identify-class requests remain correctly multicast (unaffected by the fix)."""
    with patch(ARP_LOOKUP, return_value={}):
        fuzzer = _build(_make_config())
    assert _dst_mac(fuzzer, name) == "010ecf000000"


def test_explicit_target_mac_option_overrides_resolution():
    """target_mac= lets the operator pin the unicast destination explicitly."""
    with patch(ARP_LOOKUP, return_value={"192.0.2.1": "aa:aa:aa:aa:aa:aa"}):
        fuzzer = _build(_make_config(protocol_options={"target_mac": "11:22:33:44:55:66"}))
    assert _dst_mac(fuzzer, "ProfinetDCP_BlockLength_Lie") == "112233445566"
