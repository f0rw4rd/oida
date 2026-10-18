"""
Tests for ICMPv6 framed mode (--opt include_ethernet=true).

Background: the default ICMPv6 fuzzer transport is an IPPROTO_ICMPV6 socket,
where the kernel builds the IPv6 header and always rewrites the ICMPv6
checksum (RFC 3542 s3.1). e3f5903b therefore stopped connecting
ICMPv6_Windows_IPv6_RCE (CVE-2024-38063): its patterns are IPv6 extension
headers, which that transport cannot emit -- they would only ever be ICMPv6
body bytes. include_ethernet=true switches to AF_PACKET (RAW_L2) instead, so
every connected request is a real Ethernet II + IPv6 frame, and the CVE
request can finally put real extension headers on the wire.

Checksum scope note: every message's Checksum primitive self-references its
own enclosing "ICMPv6_Header" block (boofuzz's recursion guard renders that
reference with the checksum field zeroed, which is how a self-referencing
checksum primitive works at all). In kernel mode that is harmless -- the
kernel rewrites the field regardless -- but in framed mode nothing recomputes
it, so a checksum scoped to only the fixed header fields is wrong for any
message with a trailing Data/Options block, and a real stack drops the
packet. wire() therefore retargets every such Checksum to the wrapping
"ICMPv6_PDU" block it creates (header + any trailing content) in framed mode
only; see _retarget_header_checksums in icmpv6.py. The checksum-validity
tests below cover every connected request that is not deliberately
corrupted (ICMPv6_Corrupted_Checksum keeps its bad static values; see
test_framed_mode_corrupted_checksum_survives_to_the_wire), plus the CVE
request (which computes its own full-message checksum; see
_icmpv6_with_real_checksum).
"""

import struct
import socket

import pytest
from boofuzz.mutation_context import MutationContext

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS
from tests.service_gate import require_service

pytestmark = pytest.mark.core

TARGET = "2001:db8::50"

# Every connected request that carries a real boofuzz Checksum primitive
# (block_name="ICMPv6_Header", widened to "ICMPv6_PDU" by wire() in framed
# mode) and does not deliberately corrupt it. Excludes:
# - ICMPv6_Corrupted_Checksum (deliberately bad static values; checked
#   separately by test_framed_mode_corrupted_checksum_survives_to_the_wire).
# - ICMPv6_Windows_IPv6_RCE (no Checksum primitive at all -- a hand-packed
#   Group of complete frames; checked separately below).
# - Quick_Coverage / RDNSS_Overflow / Option_Length_Attack / Malformed /
#   Bad_Neighbor / MikroTik_RDNSS / the *_Boundary requests: these hard-code
#   a static placeholder checksum (Word(..., 0, ...), not boofuzz's Checksum
#   primitive) that was always a "will be recalculated by the kernel"
#   placeholder in kernel mode and is unaffected by this change -- out of
#   scope here, same as before.
CHECKSUM_COVERED_REQUESTS = [
    "ICMPv6_Dest_Unreachable",
    "ICMPv6_Packet_Too_Big",
    "ICMPv6_Time_Exceeded",
    "ICMPv6_Parameter_Problem",
    "ICMPv6_Echo_Request",
    "ICMPv6_Echo_Reply",
    "ICMPv6_MLD_Query",
    "ICMPv6_MLDv2_Report",
    "ICMPv6_Router_Solicitation",
    "ICMPv6_Router_Advertisement",
    "ICMPv6_Neighbor_Solicitation",
    "ICMPv6_Neighbor_Advertisement",
    "ICMPv6_Redirect",
    "ICMPv6_HAAD_Request",
    "ICMPv6_HAAD_Reply",
    "ICMPv6_CPS",
    "ICMPv6_MRD_Advertisement",
    "ICMPv6_NI_Query",
    "ICMPv6_NI_Reply",
    "ICMPv6_Flood_Router",
    "ICMPv6_Fake_Advertiser",
    "ICMPv6_Parasite_NS",
    "ICMPv6_Smurf_Echo",
]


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


def _framed_fuzzer(**extra_options):
    options = {"include_ethernet": True}
    options.update(extra_options)
    return _build(_make_config(protocol_options=options))


def _node(fuzzer, name):
    for node in fuzzer.session.nodes.values():
        if node.name == name:
            return node
    raise AssertionError(f"{name} not found in session nodes")


def _connected_names(fuzzer):
    return {node.name for node in fuzzer.session.nodes.values()} - {fuzzer.session.root.name}


def _icmpv6_pseudo_header_checksum(source_ip, dest_ip, message):
    """Independent (test-local, not calling production code) RFC 8200 s8.1
    ICMPv6 checksum: ones'-complement sum over Source + Dest + Upper-Layer
    Packet Length (4 bytes) + zero-padded Next Header (58) + the message,
    with the message's own checksum field zeroed."""
    src = socket.inet_pton(socket.AF_INET6, source_ip)
    dst = socket.inet_pton(socket.AF_INET6, dest_ip)
    msg = bytearray(message)
    msg[2:4] = b"\x00\x00"
    pseudo = src + dst + struct.pack(">I", len(msg)) + b"\x00\x00\x00\x3a"
    data = bytes(pseudo) + bytes(msg)
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def _parse_frame(data):
    """Split a rendered frame into (ethertype, version, payload_length,
    next_header, hop_limit, source_ip, dest_ip, ipv6_payload)."""
    ethertype = struct.unpack(">H", data[12:14])[0]
    version = data[14] >> 4
    payload_length = struct.unpack(">H", data[18:20])[0]
    next_header = data[20]
    hop_limit = data[21]
    source_ip = socket.inet_ntop(socket.AF_INET6, data[22:38])
    dest_ip = socket.inet_ntop(socket.AF_INET6, data[38:54])
    ipv6_payload = data[54:]
    return (
        ethertype,
        version,
        payload_length,
        next_header,
        hop_limit,
        source_ip,
        dest_ip,
        ipv6_payload,
    )


def test_default_mode_is_unframed_icmpv6_socket():
    """include_ethernet defaults false: unchanged kernel ICMPV6-socket transport."""
    fuzzer = _build(_make_config())
    assert fuzzer.config.protocol_type == ProtocolType.ICMPV6


def test_framed_mode_switches_to_raw_l2():
    fuzzer = _framed_fuzzer()
    assert fuzzer.config.protocol_type == ProtocolType.RAW_L2


@pytest.mark.parametrize(
    "request_name",
    [
        "ICMPv6_Echo_Request",
        "ICMPv6_Router_Advertisement",
        "ICMPv6_Neighbor_Solicitation",
        "ICMPv6_Corrupted_Checksum",
        "ICMPv6_HAAD_Request",
        "ICMPv6_MRD_Advertisement",
        "ICMPv6_Windows_IPv6_RCE",
    ],
)
def test_framed_mode_renders_valid_ethernet_ipv6_frame(request_name):
    """Every connected request is a real Ethernet II (0x86DD) + IPv6 (version 6)
    frame whose Payload Length matches what actually follows the fixed 40-byte
    IPv6 header."""
    fuzzer = _framed_fuzzer()
    data = bytes(_node(fuzzer, request_name).render())

    assert len(data) >= 54, f"{request_name}: frame too short for Ethernet+IPv6 ({len(data)} bytes)"
    ethertype, version, payload_length, *_rest, ipv6_payload = _parse_frame(data)

    assert ethertype == 0x86DD, f"{request_name}: EtherType 0x{ethertype:04x} != 0x86DD"
    assert version == 6, f"{request_name}: IP version {version} != 6"
    assert payload_length == len(ipv6_payload), (
        f"{request_name}: Payload_Length {payload_length} != actual {len(ipv6_payload)}"
    )


@pytest.mark.parametrize("request_name", CHECKSUM_COVERED_REQUESTS)
def test_framed_mode_checksum_valid_for_every_non_corrupting_request(request_name):
    """Every connected request with a real (non-corrupting) Checksum
    primitive: its checksum must verify against an independently computed
    pseudo-header checksum over the WHOLE ICMPv6 message (header plus any
    trailing Data/Options block), not just the header fields."""
    fuzzer = _framed_fuzzer()
    data = bytes(_node(fuzzer, request_name).render())
    (
        _ethertype,
        _version,
        _payload_length,
        next_header,
        _hop_limit,
        source_ip,
        dest_ip,
        ipv6_payload,
    ) = _parse_frame(data)

    assert next_header == 58, f"{request_name}: Next Header {next_header} != 58 (ICMPv6)"
    embedded_checksum = struct.unpack(">H", ipv6_payload[2:4])[0]
    expected = _icmpv6_pseudo_header_checksum(source_ip, dest_ip, ipv6_payload)
    assert embedded_checksum == expected, (
        f"{request_name}: checksum 0x{embedded_checksum:04x} != expected 0x{expected:04x}"
    )


def test_framed_mode_corrupted_checksum_survives_to_the_wire():
    """ICMPv6_Corrupted_Checksum's deliberately bad checksum bytes must reach
    the wire unmodified in framed mode (the motivating bug: on the default
    ICMPV6 socket the kernel always overwrites this field)."""
    fuzzer = _framed_fuzzer()
    data = bytes(_node(fuzzer, "ICMPv6_Corrupted_Checksum").render())
    *_rest, source_ip, dest_ip, ipv6_payload = _parse_frame(data)

    embedded_checksum = struct.unpack(">H", ipv6_payload[2:4])[0]
    correct = _icmpv6_pseudo_header_checksum(source_ip, dest_ip, ipv6_payload)

    bad_checksum_values = {0x0000, 0xFFFF, 0x1234, 0xABCD, 0xDEAD, 0xBEEF}
    assert embedded_checksum in bad_checksum_values, (
        f"checksum 0x{embedded_checksum:04x} is not one of the request's deliberate bad values"
    )
    assert embedded_checksum != correct, "corrupted checksum happened to equal the correct one"


def test_cve_2024_38063_not_connected_in_kernel_mode():
    fuzzer = _build(_make_config())
    assert "ICMPv6_Windows_IPv6_RCE" not in _connected_names(fuzzer)


def test_cve_2024_38063_connected_only_in_framed_mode():
    fuzzer = _framed_fuzzer()
    assert "ICMPv6_Windows_IPv6_RCE" in _connected_names(fuzzer)


def test_cve_2024_38063_uses_real_chained_extension_headers():
    """The CVE request's IPv6 Next Header chain must be real extension
    headers (Hop-by-Hop=0, Destination Options=60, Fragment=44), not ICMPv6
    body bytes masquerading as header values (the bug e3f5903b worked around
    by not connecting this request at all)."""
    fuzzer = _framed_fuzzer()
    node = _node(fuzzer, "ICMPv6_Windows_IPv6_RCE")

    ext_header_types = {0, 60, 44}  # Hop-by-Hop, Destination Options, Fragment
    seen_first_next_headers = set()

    # get_mutations() yields only the non-default mutations; the default
    # (unmutated) render is the first of the 4 original patterns.
    rendered = [node.render()] + [
        node.render(MutationContext(mutations=m)) for m in node.get_mutations()
    ]
    assert len(rendered) >= 4, "expected at least the 4 original CVE-2024-38063 patterns"

    for data in rendered:
        data = bytes(data)
        (
            _ethertype,
            version,
            payload_length,
            next_header,
            _hop_limit,
            source_ip,
            dest_ip,
            ipv6_payload,
        ) = _parse_frame(data)
        assert version == 6
        assert payload_length == len(ipv6_payload)
        seen_first_next_headers.add(next_header)

    # Every one of the four patterns starts with a real extension header,
    # never Next Header=58 straight to ICMPv6 (that would mean no extension
    # header was actually emitted).
    assert seen_first_next_headers <= ext_header_types
    assert seen_first_next_headers, "no mutations observed"


def test_cve_2024_38063_final_icmpv6_message_checksum_is_valid():
    """Regardless of which extension headers precede it, the trailing ICMPv6
    message's checksum must verify against the real pseudo-header (Next
    Header 58 always, per RFC 8200 s8.1, never an extension header's own
    Next Header byte)."""
    fuzzer = _framed_fuzzer()
    node = _node(fuzzer, "ICMPv6_Windows_IPv6_RCE")
    data = bytes(node.render())
    (
        _ethertype,
        _version,
        _payload_length,
        _next_header,
        _hop_limit,
        source_ip,
        dest_ip,
        ipv6_payload,
    ) = _parse_frame(data)

    # The ICMPv6 message is always the last 18 bytes: 8-byte Echo header + 14
    # bytes "CVE-2024-38063" (see _build_cve_windows_ipv6_rce).
    icmpv6_message = ipv6_payload[-22:]
    assert icmpv6_message[:1] == b"\x80", "expected an Echo Request (type 128)"

    embedded_checksum = struct.unpack(">H", icmpv6_message[2:4])[0]
    expected = _icmpv6_pseudo_header_checksum(source_ip, dest_ip, icmpv6_message)
    assert embedded_checksum == expected
