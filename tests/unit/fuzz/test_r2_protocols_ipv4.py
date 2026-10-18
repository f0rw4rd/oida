"""Round-2 review regressions for the IPv4 fuzzer (src/oida/fuzz/protocols/ipv4.py).

Covers three CONFIRMED findings:

1. IPv4_Teardrop_First / IPv4_Teardrop_Overlap had zero fuzzable primitives
   (Static only), so boofuzz never generated a test case for them: the
   Teardrop CVE-1999-0015 exploit was never actually sent.
2. Every Group() in this file lost its first listed value: boofuzz's
   Group.__init__ moves values[0] into default_value and removes it from
   .values, and mutations() only yields .values, so the first (often the
   flagship CVE) packet in each Group was never sent as a test case.
3. IPv4_TCP/IPv4_ICMP's transport checksums, and the hand-packed Land
   attack / loopback ICMP / Ripple20 ICMP-embedded-IP exploit packets,
   carried a zero transport checksum, which a real stack drops before
   exercising anything past the IP layer (0 is never legal for TCP, and
   invalid for a non-empty ICMP message).
"""

import struct

import pytest

from tests.unit.fuzz.test_review_protocols_ipv4 import _build, _group_values, _node, _sum16

pytestmark = pytest.mark.core


def _ip(rendered):
    assert rendered[12:14] == b"\x08\x00"
    return rendered[14:]


def _find_group(node):
    """Find the (only) Group primitive in a node, searching nested Blocks.

    node.stack only lists a Request's direct children; IPv4_IHL_Underflow,
    IPv4_Corrupted_Checksum and IPv4_Incorrect_Length nest their Group one
    Block deeper than the Group()-at-top-level requests _group_values()
    (in test_review_protocols_ipv4) was written for.
    """

    def walk(items):
        for item in items:
            if hasattr(item, "values"):
                return item
            if hasattr(item, "stack"):
                found = walk(item.stack)
                if found is not None:
                    return found
        return None

    return walk(node.stack)


# ---------------------------------------------------------------------------
# Finding 1: Teardrop requests must actually generate a test case.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["IPv4_Teardrop_First", "IPv4_Teardrop_Overlap"])
def test_teardrop_requests_generate_at_least_one_mutation(name):
    fuzzer = _build(enabled_requests=["IPv4_Teardrop_First", "IPv4_Teardrop_Overlap"])
    node = _node(fuzzer, name)
    assert node.num_mutations() >= 1, (
        f"{name} has zero fuzzable primitives: boofuzz will never generate a "
        "test case for it and the Teardrop exploit (CVE-1999-0015) is never sent"
    )


def test_teardrop_default_payload_is_the_exact_exploit_bytes():
    # The fix (a Group wrapped in _all_values) must not change what gets
    # rendered by default: it should still be the exact Teardrop bytes.
    fuzzer = _build(enabled_requests=["IPv4_Teardrop_First", "IPv4_Teardrop_Overlap"])
    first = _ip(_node(fuzzer, "IPv4_Teardrop_First").render())
    second = _ip(_node(fuzzer, "IPv4_Teardrop_Overlap").render())
    assert first[20:] == b"A" * 40
    assert second[20:] == b"B" * 20


# ---------------------------------------------------------------------------
# Finding 2: a Group's first listed value must be a real, sendable mutation.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name,expected_count",
    [
        ("IPv4_Quick_Coverage", 10),
        ("IPv4_Fragment_Exploits", 6),
        ("IPv4_Option_Exploits", 6),
        ("IPv4_Integer_Exploits", 6),
        ("IPv4_Ripple20_Attacks", 8),
        ("IPv4_State_Attacks", 4),
        ("IPv4_Corrupted_Checksum", 4),
        ("IPv4_Incorrect_Length", 5),
        ("IPv4_IHL_Underflow", 5),
    ],
)
def test_group_sends_every_listed_value_including_the_first(name, expected_count):
    fuzzer = _build(enabled_requests=[name])
    node = _node(fuzzer, name)
    group = _find_group(node)
    values = list(group.values)
    assert len(values) == expected_count, (
        f"{name}: expected all {expected_count} listed values to be sendable "
        f"mutations, got {len(values)} (boofuzz Group drops values[0] into "
        "default_value unless the production code compensates)"
    )
    assert node.num_mutations() == expected_count


# ---------------------------------------------------------------------------
# Finding 3: transport checksums on TCP/ICMP packets must be valid.
# ---------------------------------------------------------------------------


def _tcp_checksum_valid(ip_packet):
    ihl = (ip_packet[0] & 0x0F) * 4
    seg = ip_packet[ihl:]
    pseudo = ip_packet[12:20] + struct.pack(">BBH", 0, 6, len(seg))
    return _sum16(pseudo + seg) == 0xFFFF


def _icmp_checksum_valid(ip_packet):
    ihl = (ip_packet[0] & 0x0F) * 4
    return _sum16(ip_packet[ihl:]) == 0xFFFF


def test_ipv4_tcp_request_has_valid_tcp_checksum():
    fuzzer = _build(enabled_requests=["IPv4_TCP"])
    packet = _ip(_node(fuzzer, "IPv4_TCP").render())
    assert packet[9] == 6
    assert _tcp_checksum_valid(packet)


def test_ipv4_icmp_request_has_valid_icmp_checksum():
    fuzzer = _build(enabled_requests=["IPv4_ICMP"])
    packet = _ip(_node(fuzzer, "IPv4_ICMP").render())
    assert packet[9] == 1
    assert _icmp_checksum_valid(packet)


def test_state_attacks_land_packet_has_valid_tcp_checksum():
    fuzzer = _build(enabled_requests=["IPv4_State_Attacks"])
    node = _node(fuzzer, "IPv4_State_Attacks")
    land = _group_values(node)[0]  # Self-targeting packet (Land attack variant)
    assert land[9] == 6
    assert _tcp_checksum_valid(land)


def test_state_attacks_loopback_icmp_has_valid_checksum():
    fuzzer = _build(enabled_requests=["IPv4_State_Attacks"])
    node = _node(fuzzer, "IPv4_State_Attacks")
    loopback = _group_values(node)[2]  # Loopback routing confusion
    assert loopback[9] == 1
    assert _icmp_checksum_valid(loopback)


def test_ripple20_icmp_embedded_ip_has_valid_checksum():
    fuzzer = _build(enabled_requests=["IPv4_Ripple20_Attacks"])
    node = _node(fuzzer, "IPv4_Ripple20_Attacks")
    icmp_pkt = _group_values(node)[6]  # ICMP Destination Unreachable w/ embedded IP
    assert icmp_pkt[9] == 1
    assert _icmp_checksum_valid(icmp_pkt)
