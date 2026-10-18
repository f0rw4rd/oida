"""
Round-2 review regressions for src/oida/fuzz/protocols/icmpv6.py.

Finding 1 (critical): in framed mode (--opt include_ethernet=true), the
three primary CVE-targeted requests (ICMPv6_RDNSS_Overflow,
ICMPv6_Bad_Neighbor, ICMPv6_MikroTik_RDNSS) and all five *_Boundary
requests (Type/Code/Hop_Limit/MTU/Prefix) used a static placeholder
Word("Checksum", 0, ...) instead of a real checksum. That placeholder was
only ever harmless on the kernel IPPROTO_ICMPV6 socket (which overwrites
the field regardless); framed mode has no kernel step to fix it up, so
these requests went out with a literal 0x0000 ICMPv6 checksum, which a
standards-compliant target drops before it ever reaches NDP/RA parsing
(RFC 4443 s2.3). Fixed by giving the three CVE-targeted requests a real
boofuzz Checksum primitive (same convention as every other connected
request, widened to cover the whole message by _retarget_header_checksums
in framed mode) and by patching the two raw-byte *_Boundary Groups
(Type/Code) with _icmpv6_with_real_checksum at build time; Hop_Limit/MTU/
Prefix already had a per-message header Block, so they get the same real
Checksum primitive treatment as the three CVE-targeted requests.

Finding 2 (high): CVE-2024-38063's Hop-by-Hop and Destination-Options
extension-header variants (_build_cve_windows_ipv6_rce) were fully
well-formed per their own declared Hdr Ext Len, despite the code and
docstring claiming they reproduce an oversized-option overrun. Fixed by
giving the PadN / unrecognized-option Option Data Len field a value (20)
that genuinely exceeds the declared 8-byte extension header.
"""

import socket
import struct
from unittest import mock

import oida.fuzz.protocols.icmpv6 as m_icmpv6
from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS
from oida.fuzz.protocols.icmpv6 import ICMPv6Fuzzer
from tests.service_gate import require_service

TARGET = "2001:db8::50"

# Requests that this round's fix moved off a static placeholder Word
# checksum and onto a real boofuzz Checksum primitive (or, for the two
# raw-byte Boundary Groups, a build-time _icmpv6_with_real_checksum patch).
FIXED_CHECKSUM_REQUESTS = [
    "ICMPv6_RDNSS_Overflow",
    "ICMPv6_Bad_Neighbor",
    "ICMPv6_MikroTik_RDNSS",
    "ICMPv6_Type_Boundary",
    "ICMPv6_Code_Boundary",
    "ICMPv6_Hop_Limit_Boundary",
    "ICMPv6_MTU_Boundary",
    "ICMPv6_Prefix_Boundary",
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


def _icmpv6_pseudo_header_checksum(source_ip, dest_ip, message):
    """Independent (test-local, not calling production code) RFC 8200 s8.1
    ICMPv6 checksum, mirroring test_icmpv6_framed_mode.py's helper."""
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
    next_header = data[20]
    source_ip = socket.inet_ntop(socket.AF_INET6, data[22:38])
    dest_ip = socket.inet_ntop(socket.AF_INET6, data[38:54])
    ipv6_payload = data[54:]
    return next_header, source_ip, dest_ip, ipv6_payload


def _render_checksum(fuzzer, request_name):
    data = bytes(_node(fuzzer, request_name).render())
    next_header, source_ip, dest_ip, ipv6_payload = _parse_frame(data)
    assert next_header == 58, f"{request_name}: Next Header {next_header} != 58 (ICMPv6)"
    embedded = struct.unpack(">H", ipv6_payload[2:4])[0]
    expected = _icmpv6_pseudo_header_checksum(source_ip, dest_ip, ipv6_payload)
    return embedded, expected


def test_framed_mode_checksum_valid_for_previously_static_placeholder_requests():
    """Regression for finding 1: these requests must no longer put a literal
    0x0000 ICMPv6 checksum on the wire in framed mode.

    red_before: before the fix, every one of these rendered embedded ==
    0x0000 while expected was a nonzero RFC 8200 pseudo-header checksum
    (confirmed by running the review's repro script against the
    pre-fix code: RDNSS_Overflow 0x0000 != 0xaf93, Bad_Neighbor 0x0000 !=
    0x75b2, MikroTik_RDNSS 0x0000 != 0x5678, Type_Boundary 0x0000 !=
    0xd306, and the same shape for Code/Hop_Limit/MTU/Prefix_Boundary).
    """
    fuzzer = _framed_fuzzer()
    for request_name in FIXED_CHECKSUM_REQUESTS:
        embedded, expected = _render_checksum(fuzzer, request_name)
        assert embedded != 0x0000, (
            f"{request_name}: checksum is still the literal 0x0000 placeholder"
        )
        assert embedded == expected, (
            f"{request_name}: checksum 0x{embedded:04x} != expected 0x{expected:04x}"
        )


def test_framed_mode_checksum_still_harmless_placeholder_in_kernel_mode():
    """The real Checksum primitive must not break the default (kernel
    ICMPV6-socket) transport for the three newly-fixed CVE-targeted
    requests: it renders some value (the kernel overwrites it regardless),
    and the request must still build and connect without error."""
    fuzzer = _build(_make_config())
    for request_name in ("ICMPv6_RDNSS_Overflow", "ICMPv6_Bad_Neighbor", "ICMPv6_MikroTik_RDNSS"):
        data = bytes(_node(fuzzer, request_name).render())
        assert len(data) > 4


def _parse_ext_header_options(ext_header_bytes):
    """Minimal RFC 8200 s4.3/s4.6 extension-header option parser: returns
    (declared_total_len, actual_len, overrun) where overrun is True iff some
    option's declared length runs past the header's own declared
    Hdr Ext Len."""
    hdr_ext_len = ext_header_bytes[1]
    declared_total = (hdr_ext_len + 1) * 8
    opts = ext_header_bytes[2:declared_total]
    pos = 0
    overrun = False
    while pos < len(opts):
        opt_type = opts[pos]
        if opt_type == 0:
            pos += 1
            continue
        opt_len = opts[pos + 1]
        if pos + 2 + opt_len > len(opts):
            overrun = True
            break
        pos += 2 + opt_len
    return declared_total, len(ext_header_bytes), overrun


def test_cve_2024_38063_extension_headers_actually_overrun():
    """Regression for finding 2: hop_by_hop() and destination_options() in
    _build_cve_windows_ipv6_rce must build an extension header whose
    option declares more data than the header's own Hdr Ext Len allows,
    matching the docstring's claim and the CVE's malformed-Destination-
    Options trigger class.

    red_before: before the fix, hop_by_hop(58) produced a PadN option
    (Type=1, Option Data Len=4) with exactly 4 data bytes following --
    2 (fixed) + 2 (option header) + 4 (option data) = 8 bytes, exactly
    matching the declared Hdr Ext Len=0 (8-byte) header with nothing left
    over, i.e. well-formed, not an overrun (confirmed by running the
    parser above against the pre-fix byte strings and getting
    overrun=False for both hop_by_hop and destination_options).
    """
    # Exercise the actual nested functions via the real builder method, not
    # a hand-copied re-implementation, so this test breaks if
    # _build_cve_windows_ipv6_rce's byte layout changes. Capture the raw
    # `frames` list passed into Group(): Group's own __init__ picks
    # values[0] as its default_value and removes it from .values (standard
    # boofuzz behavior, not a bug here), so reading node.stack[0].values
    # after construction would silently lose the first (hop_by_hop)
    # variant.
    captured = {}
    real_group = m_icmpv6.Group

    def capturing_group(name, values=None, **kwargs):
        if name == "cve_2024_38063_patterns":
            captured["frames"] = list(values)
        return real_group(name, values=values, **kwargs)

    fuzzer = ICMPv6Fuzzer.__new__(ICMPv6Fuzzer)
    with mock.patch.object(m_icmpv6, "Group", capturing_group):
        fuzzer._build_cve_windows_ipv6_rce(
            "fe80::1", "2001:db8::50", 255, "00:11:22:33:44:55", "33:33:00:00:00:01"
        )

    frames = captured["frames"]
    assert len(frames) == 4

    # frames[0] is the Hop-by-Hop Options -> ICMPv6 variant; frames[1] is
    # Destination Options -> ICMPv6 (see _build_cve_windows_ipv6_rce's
    # `variants` list, in that order).
    hop_by_hop_frame = frames[0]
    destination_options_frame = frames[1]

    # Ethernet (14) + IPv6 fixed header (40) = 54 bytes before the
    # extension header begins.
    hop_by_hop_ext = hop_by_hop_frame[54:]
    destination_options_ext = destination_options_frame[54:]

    declared, actual, overrun = _parse_ext_header_options(hop_by_hop_ext)
    assert overrun, (
        f"Hop-by-Hop Options variant is well-formed (declared={declared}, actual={actual}), "
        "not the oversized-option overrun the docstring claims"
    )

    declared, actual, overrun = _parse_ext_header_options(destination_options_ext)
    assert overrun, (
        f"Destination Options variant is well-formed (declared={declared}, actual={actual}), "
        "not the oversized-option overrun the docstring claims"
    )
