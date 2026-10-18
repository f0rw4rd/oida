"""Review regressions for the IPv4 fuzzer: wire-correct baseline and exploit packets."""

import struct

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS

pytestmark = pytest.mark.core

RAW_BLOB_REQUESTS = [
    "IPv4_Quick_Coverage",
    "IPv4_Fragment_Exploits",
    "IPv4_Option_Exploits",
    "IPv4_Integer_Exploits",
    "IPv4_Ripple20_Attacks",
    "IPv4_State_Attacks",
]


def _build(enabled_requests=None, **protocol_options):
    config = FuzzerConfig(
        target_ip="192.168.1.100",
        target_port=0,
        protocol_type=ProtocolType.RAW,
        enumerate=False,
        enabled_requests=enabled_requests,
        protocol_options=protocol_options,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    return PROTOCOL_FUZZERS["ipv4"](config=config, connection_factory=MockConnectionFactory())


def _node(fuzzer, name):
    return {n.name: n for n in fuzzer.session.nodes.values()}[name]


def _group_values(node):
    group = [c for c in node.stack if hasattr(c, "values")][0]
    # boofuzz's Group pulls its first constructor value out as default_value
    # and drops it from .values; ipv4.py's _all_values prepends a duplicate
    # of the first value before construction so that duplicate (not the real
    # first entry) absorbs the drop, leaving .values holding the full,
    # correctly-ordered set the Group was built with.
    return list(group.values)


def _sum16(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def _ip(rendered):
    assert rendered[12:14] == b"\x08\x00"
    return rendered[14:]


def test_basic_total_length_matches_packet():
    ip = _ip(_node(_build(), "IPv4_Basic").render())
    assert struct.unpack(">H", ip[2:4])[0] == len(ip)


@pytest.mark.parametrize("name", RAW_BLOB_REQUESTS)
def test_raw_blob_requests_carry_valid_ip_checksum(name):
    node = _node(_build(enabled_requests=[name]), name)
    checked = 0
    for i, ip in enumerate(_group_values(node)):
        ihl = (ip[0] & 0x0F) * 4
        if ip[0] >> 4 != 4 or ihl < 20 or ihl > len(ip):
            continue  # deliberately malformed version/IHL cases
        assert _sum16(ip[:ihl]) == 0xFFFF, (name, i, ip[:20].hex())
        checked += 1
    assert checked


def test_quick_coverage_tcp_icmp_transport_checksums():
    # Only the "Basic", "TOS/DSCP variations" (both protocol 6/TCP, a full
    # 20-byte TCP header follows) and "ICMP Echo Request" entries of
    # packet_types carry a real transport segment; the others (UDP, options,
    # fragment, malformed, GRE/ESP/AH) either use a legally-zero UDP checksum
    # or have no TCP/ICMP segment to check.
    node = _node(_build(enabled_requests=["IPv4_Quick_Coverage"]), "IPv4_Quick_Coverage")
    values = _group_values(node)
    for value in (values[0], values[6]):  # Basic (TCP), TOS/DSCP variations (TCP)
        assert value[9] == 6
        ihl = (value[0] & 0x0F) * 4
        seg = value[ihl:]
        assert len(seg) == 20
        pseudo = value[12:20] + struct.pack(">BBH", 0, 6, len(seg))
        assert _sum16(pseudo + seg) == 0xFFFF
    icmp = values[2]  # ICMP Echo Request
    assert icmp[9] == 1
    ihl = (icmp[0] & 0x0F) * 4
    assert _sum16(icmp[ihl:]) == 0xFFFF


def test_with_options_header_is_self_consistent():
    ip = _ip(_node(_build(include_options=True), "IPv4_With_Options").render())
    ihl = (ip[0] & 0x0F) * 4
    assert struct.unpack(">H", ip[2:4])[0] == len(ip)
    opts = ip[20:ihl]
    # option list parses exactly to the header end, no byte spills into the payload
    i = 0
    while i < len(opts):
        if opts[i] in (0, 1):
            i += 1
            continue
        i += opts[i + 1]
    assert i == len(opts)
    assert ip[ihl:].startswith(b"ipv4-options-payload")


def _frag(ip):
    return (struct.unpack(">H", ip[6:8])[0] & 0x1FFF) * 8, struct.unpack(">H", ip[2:4])[0] - 20


def test_teardrop_fragments_overlap_and_are_sent_as_a_pair():
    fuzzer = _build(enabled_requests=["IPv4_Teardrop_First", "IPv4_Teardrop_Overlap"])
    first = _node(fuzzer, "IPv4_Teardrop_First")
    second = _node(fuzzer, "IPv4_Teardrop_Overlap")
    # the overlap request is chained after the first, so boofuzz sends both
    assert second.id in {e.dst for e in fuzzer.session.edges_from(first.id)}
    a_off, a_len = _frag(_ip(first.render()))
    b_off, b_len = _frag(_ip(second.render()))
    assert a_off < b_off + b_len and b_off < a_off + a_len
