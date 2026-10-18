"""Length/offset fields must equal the actual byte lengths across mutations.

Each fuzzer below used to hard-code (or mis-compute) a length so the frame
self-described the wrong size and a real parser never reached the mutated field.
These tests render the baseline plus real mutations and check the self-described
lengths against the rendered bytes.  Requests whose point is a bad length
(``*_Length_Lie``, ``*_Mismatch``, ...) are intentionally not asserted.
"""

import itertools
import struct

import pytest
from boofuzz.mutation_context import MutationContext

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS

MAX_MUTATIONS = 60


def build(proto, port, options=None, ptype=ProtocolType.TCP):
    config = FuzzerConfig(
        target_ip="127.0.0.1", target_port=port, protocol_type=ptype, enumerate=False
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    config.protocol_options.update(options or {})
    return PROTOCOL_FUZZERS[proto](config=config, connection_factory=MockConnectionFactory())


def node_of(fz, name):
    return next(n for n in fz.session.nodes.values() if getattr(n, "name", "") == name)


def renders(node, limit=MAX_MUTATIONS):
    yield "default", node.render()
    for mutation in itertools.islice(node.get_mutations(), limit):
        yield repr(mutation)[:300], node.render(MutationContext(mutation))


def renders_of(node, field_suffix, limit=MAX_MUTATIONS):
    """Renders of mutations that target a field whose qualified name ends in ``field_suffix``."""
    n = 0
    for mutation in node.get_mutations():
        if not any(m.qualified_name.endswith(field_suffix) for m in mutation):
            continue
        yield node.render(MutationContext(mutation))
        n += 1
        if n >= limit:
            return


def check_all(fz, name, check, limit=MAX_MUTATIONS, minimum=3):
    node = node_of(fz, name)
    n = 0
    for label, data in renders(node, limit):
        try:
            check(data)
        except AssertionError as exc:
            raise AssertionError(f"{name} [{label}]: {exc}") from exc
        n += 1
    assert n >= minimum
    return n


# --------------------------------------------------------------------------
# DICOM
# --------------------------------------------------------------------------
def _dicom_items(data: bytes, pos: int, end: int):
    """Walk UL variable items [type, 0, len16, value] and assert they tile [pos, end)."""
    items = []
    while pos < end:
        assert pos + 4 <= end, "truncated item header"
        itype, ln = data[pos], struct.unpack(">H", data[pos + 2 : pos + 4])[0]
        assert pos + 4 + ln <= end, f"item 0x{itype:02x} overruns its container"
        items.append((itype, data[pos + 4 : pos + 4 + ln]))
        pos += 4 + ln
    assert pos == end
    return items


def _assert_pdu(data: bytes, ptype: int):
    assert data[0] == ptype
    assert struct.unpack(">I", data[2:6])[0] == len(data) - 6, "PDU length != body length"


def _assert_dicom_assoc(data: bytes):
    _assert_pdu(data, 0x01)
    items = _dicom_items(data, 6 + 68, len(data))
    assert [t for t, _ in items][-1] == 0x50


def _assert_dicom_presctx(data: bytes):
    _assert_pdu(data, 0x01)
    if len(data) > 0xFFFF:  # 16-bit item lengths cannot describe it; clamped
        return
    _assert_dicom_assoc(data)
    items = _dicom_items(data, 6 + 68, len(data))
    pc = [v for t, v in items if t == 0x20][-1]
    sub = _dicom_items(pc, 4, len(pc))
    assert [t for t, _ in sub] == [0x30, 0x40]


def _assert_dicom_traversal(data: bytes):
    # The request sends the Storage A-ASSOCIATE-RQ ahead of the P-DATA-TF in one
    # node; peel that (self-consistent) PDU off and check the P-DATA that follows.
    assert data[0] == 0x01
    data = data[6 + struct.unpack(">I", data[2:6])[0] :]
    _assert_pdu(data, 0x04)
    assert struct.unpack(">I", data[6:10])[0] == len(data) - 10, "PDV length != body"
    cmd = data[12:]  # after pdv length(4) + ctx id + msg control
    g, e, ln = struct.unpack("<HHI", cmd[:8])
    assert (g, e, ln) == (0, 0, 4)
    group_len = struct.unpack("<I", cmd[8:12])[0]
    assert group_len == len(cmd) - 12, "command group length != following elements"
    pos = 12
    last = None
    while pos < len(cmd):
        g, e, ln = struct.unpack("<HHI", cmd[pos : pos + 8])
        assert pos + 8 + ln <= len(cmd), "element overruns command set"
        last = (e, cmd[pos + 8 : pos + 8 + ln])
        pos += 8 + ln
    assert pos == len(cmd)
    assert last[0] == 0x1000


@pytest.fixture(scope="module")
def dicom_fuzzer():
    return build("dicom", 104)


@pytest.mark.parametrize(
    "name,check",
    [
        ("DICOM_PresContext_Overflow", _assert_dicom_presctx),
        ("DICOM_CStore_UID_Traversal", _assert_dicom_traversal),
        ("DICOM_AETitle_Overflow", lambda d: _assert_pdu(d, 0x01)),
    ],
)
def test_dicom_framing_recomputed(dicom_fuzzer, name, check):
    check_all(dicom_fuzzer, name, check)


def test_dicom_traversal_payload_reaches_wire_whole(dicom_fuzzer):
    """The UID element carries the full traversal string (not truncated by a stale length)."""
    data = node_of(dicom_fuzzer, "DICOM_CStore_UID_Traversal").render()
    assert data.endswith(b"../../../../etc/passwd")


# --------------------------------------------------------------------------
# DNP3 (link-layer LEN = 5 + user-data bytes; CRC after header and each 16-byte block)
# --------------------------------------------------------------------------
DNP3_REQUESTS = [
    "DNP3_Quick_FC_Coverage",
    "DNP3_Object_Count_Overflow",
    "DNP3_Qualifier_Boundary",
    "DNP3_Object_Group_Boundary",
    "DNP3_IIN_Master",
]


def _assert_dnp3_link(data: bytes):
    assert data[:2] == b"\x05\x64"
    user = data[2] - 5
    assert user > 0
    blocks = (user + 15) // 16
    assert len(data) == 10 + user + 2 * blocks, (
        f"link LEN {data[2]} implies {10 + user + 2 * blocks} bytes, rendered {len(data)}"
    )


@pytest.mark.parametrize("name", DNP3_REQUESTS)
def test_dnp3_link_length_matches_user_data(name):
    node = node_of(build("dnp3", 20000), name)
    n = 0
    for label, data in renders(node, 300):
        if ".Length" in label:  # the helper-built Length byte is itself a fuzz target
            continue
        try:
            _assert_dnp3_link(data)
        except AssertionError as exc:
            raise AssertionError(f"{name} [{label}]: {exc}") from exc
        n += 1
    assert n >= 3


# --------------------------------------------------------------------------
# IPv4
# --------------------------------------------------------------------------
def test_ipv4_basic_total_length_matches_datagram():
    fz = build("ipv4", 0, {"include_ethernet": False}, ptype=ProtocolType.RAW)

    def check(data):
        assert data[0] == 0x45
        total = struct.unpack(">H", data[2:4])[0]
        assert total == len(data), f"Total_Length {total} != datagram {len(data)}"
        acc = sum(struct.unpack(">10H", data[:20]))
        while acc >> 16:
            acc = (acc & 0xFFFF) + (acc >> 16)
        assert acc == 0xFFFF, "IPv4 header checksum invalid"

    node = node_of(fz, "IPv4_Basic")
    check(node.render())
    n = 0
    for data in renders_of(node, "Payload.Data"):
        check(data)
        n += 1
    assert n >= 10, "payload mutations must be exercised (lengths vary)"


# --------------------------------------------------------------------------
# TCP
# --------------------------------------------------------------------------
def _walk_tcp_options(opts: bytes):
    """Yield (kind, length) for each option; assert lengths tile the option area exactly."""
    pos = 0
    while pos < len(opts):
        kind = opts[pos]
        if kind == 0:  # EOL: the rest must be padding
            assert set(opts[pos:]) == {0}
            return
        if kind == 1:
            pos += 1
            yield kind, 1
            continue
        assert pos + 1 < len(opts), "option length byte missing"
        length = opts[pos + 1]
        assert length >= 2 and pos + length <= len(opts), (
            f"option kind {kind} length {length} overruns options area"
        )
        yield kind, length
        pos += length
    assert pos == len(opts)


def _assert_tcp_options(data: bytes, expect_kinds, whole_segment=True):
    doff = (data[12] >> 4) * 4
    if whole_segment:
        assert doff == len(data), f"Data_Offset declares {doff}, segment is {len(data)}"
    opts = data[20:doff]
    kinds = [k for k, _ in _walk_tcp_options(opts) if k not in (0, 1)]
    assert kinds == expect_kinds


TCP_SYN_KINDS = [2, 3, 4, 8, 28, 34]


@pytest.mark.parametrize("name", ["TCP_SYN", "TCP_SYN_ACK", "TCP_ECN_Setup"])
def test_tcp_handshake_options_padded_and_offset_matches(name):
    fz = build("tcp", 80, {"enable_advanced": True}, ptype=ProtocolType.TCP)
    node = node_of(fz, name)
    seen = 0
    for label, data in renders(node, 120):
        if "Data_Offset" in label:  # the offset byte itself is the fuzz target
            continue
        try:
            _assert_tcp_options(data, TCP_SYN_KINDS)
        except AssertionError as exc:
            raise AssertionError(f"{name} [{label}]: {exc}") from exc
        seen += 1
    assert seen >= 10


def test_tcp_tfo_cookie_length_matches_cookie():
    fz = build("tcp", 80, {"enable_advanced": True})
    for label, data in renders(node_of(fz, "TCP_SYN"), 120):
        if "Data_Offset" in label:
            continue
        opts = data[20 : (data[12] >> 4) * 4]
        pos = 0
        while pos < len(opts) and opts[pos] not in (0,):
            if opts[pos] == 1:
                pos += 1
                continue
            if opts[pos] == 34:
                cookie = opts[pos + 2 : pos + opts[pos + 1]]
                assert 4 <= len(cookie) <= 16, label
            pos += opts[pos + 1]


def test_tcp_mptcp_option_length_is_one_byte_in_second_position():
    fz = build("tcp", 80, {"enable_advanced": True})
    for label, data in renders(node_of(fz, "TCP_MPTCP"), 120):
        if "Data_Offset" in label:
            continue
        assert data[20] == 30, label  # MPTCP kind
        _assert_tcp_options(data, [30], whole_segment=False)
    default = node_of(fz, "TCP_MPTCP").render()
    assert default[21] == 16  # kind + length + subtype + key(8) + token(4) + flags(1)


# --------------------------------------------------------------------------
# HTTP/2
# --------------------------------------------------------------------------
def test_http2_padded_data_frame_length_matches_payload():
    fz = build("http2", 80)
    node = node_of(fz, "http2_padded_data")

    def check(data):
        assert int.from_bytes(data[:3], "big") == len(data) - 9, (
            f"frame length {int.from_bytes(data[:3], 'big')} != payload {len(data) - 9}"
        )
        assert data[3] == 0  # DATA

    assert len(node.render()) == 9 + 30  # pad_len(1) + 19 + 10
    check(node.render())
    n = 0
    for data in renders_of(node, "payload"):
        check(data)
        n += 1
    assert n >= 5


# --------------------------------------------------------------------------
# ADS
# --------------------------------------------------------------------------
def test_ads_sum_read_write_baseline_is_self_consistent():
    fz = build("ads", 48898)
    data = node_of(fz, "ADS_SumReadWrite").render()
    # AMS/TCP header (6) + AMS header (32) then IndexGroup, IndexOffset, Read/WriteLength
    assert struct.unpack("<I", data[2:6])[0] == len(data) - 6, "AMS/TCP length"
    assert struct.unpack("<I", data[6 + 20 : 6 + 24])[0] == len(data) - 38, "AMS data length"
    body = data[38:]
    _, count, read_len, write_len = struct.unpack("<IIII", body[:16])
    write_data = body[16:]
    assert write_len == len(write_data), f"WriteLength {write_len} != {len(write_data)} bytes"
    assert count * 12 == len(write_data), (
        f"declared {count} sub-commands, carries {len(write_data) // 12}"
    )
    assert read_len == 4 * count + 8  # error codes + two 4-byte reads


# --------------------------------------------------------------------------
# DNS / mDNS
# --------------------------------------------------------------------------
def _dns_skip_name(msg: bytes, pos: int) -> int:
    """Return the offset after the (possibly compressed) name at pos."""
    while True:
        assert pos < len(msg), "name overruns message"
        n = msg[pos]
        if n == 0:
            return pos + 1
        if n & 0xC0 == 0xC0:
            return pos + 2
        pos += 1 + n


def _dns_walk(msg: bytes):
    """Walk every question/RR; assert each RDLENGTH fits and the message ends exactly.

    Returns the list of (type, rdata) for all resource records.
    """
    qd, an, ns, ar = struct.unpack(">4H", msg[4:12])
    pos = 12
    for _ in range(qd):
        pos = _dns_skip_name(msg, pos) + 4
    rrs = []
    for _ in range(an + ns + ar):
        pos = _dns_skip_name(msg, pos)
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", msg[pos : pos + 10])
        pos += 10
        assert pos + rdlen <= len(msg), f"RDLENGTH {rdlen} overruns message"
        rrs.append((rtype, msg[pos : pos + rdlen]))
        pos += rdlen
    assert pos == len(msg), f"{len(msg) - pos} trailing bytes after last RR"
    return rrs


def test_dns_cache_poisoning_ns_rdlength():
    fz = build("dns", 53, ptype=ProtocolType.UDP)
    node = node_of(fz, "DNS_CACHE_POISONING")
    default = node.render()
    rrs = _dns_walk(default)
    ns_rdata = [r for t, r in rrs if t == 2][0]
    assert ns_rdata == b"\x04evil\x05local\x00"
    assert len(ns_rdata) == 12
    # rdata is the message tail: the NS RDLENGTH must equal the bytes that follow it
    pos = len(default) - 12 - 2
    n = 0
    for data in list(renders_of(node, "ns_label")) + list(renders_of(node, "ns_domain")):
        assert struct.unpack(">H", data[pos : pos + 2])[0] == len(data) - pos - 2
        n += 1
    assert n >= 5


def test_dns_chain_query_option_lengths():
    fz = build("dns", 53, ptype=ProtocolType.UDP)
    node = node_of(fz, "DNS_CHAIN_QUERY")
    default = node.render()
    pos = len(default) - 16 - 2  # edns RDLEN position
    assert struct.unpack(">H", default[pos : pos + 2])[0] == 16
    rdata = default[pos + 2 :]
    assert struct.unpack(">HH", rdata[:4]) == (13, 12)
    n = 0
    for data in list(renders_of(node, "ctp_label1")) + list(renders_of(node, "ctp_label2")):
        assert struct.unpack(">H", data[pos : pos + 2])[0] == len(data) - pos - 2
        assert struct.unpack(">H", data[pos + 4 : pos + 6])[0] == len(data) - pos - 6
        n += 1
    assert n >= 5


@pytest.mark.parametrize("name,rtype", [("Variable_Records", 33), ("Negative_Response", 47)])
def test_mdns_rdlengths_match_rdata(name, rtype):
    fz = build("mdns", 5353, ptype=ProtocolType.UDP)
    rrs = _dns_walk(node_of(fz, name).render())
    rdata = [r for t, r in rrs if t == rtype][0]
    assert len(rdata) == {33: 22, 47: 20}[rtype]


# --------------------------------------------------------------------------
# Modbus
# --------------------------------------------------------------------------
def test_modbus_write_multiple_variants_are_self_consistent():
    # Write_Multiple is only registered when writes are explicitly enabled.
    fz = build("modbus", 502, {"enable_write": True})
    node = node_of(fz, "Write_Multiple")

    default = node.render()
    pdu = default[7:]
    assert pdu[0] == 0x0F and struct.unpack(">H", pdu[3:5])[0] == 2
    assert pdu[5] == 1 and len(pdu[6:]) == 1, "2 coils -> byte count 1, 1 data byte"
    assert struct.unpack(">H", default[4:6])[0] == len(default) - 6, "MBAP length"

    seen_fcs = set()
    n = 0
    for label, data in renders(node, 200):
        pdu = data[7:]
        assert struct.unpack(">H", data[4:6])[0] == len(data) - 6, f"MBAP length [{label}]"
        if "Byte_Count" in label or "Register_Values" in label:
            continue  # the mutated count/data is the attack, not asserted
        qty = struct.unpack(">H", pdu[3:5])[0]
        if pdu[0] == 0x0F:
            want = min((qty + 7) // 8, 255)
        elif pdu[0] == 0x10:
            want = 2 * qty
        else:
            continue
        seen_fcs.add(pdu[0])
        assert pdu[5] == want & 0xFF and len(pdu[6:]) == want, f"[{label}] qty={qty}"
        n += 1
    assert n >= 5
    assert seen_fcs == {0x0F, 0x10}


# --------------------------------------------------------------------------
# ASN.1 codec
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "oid,expected",
    [
        ("2.999.1", "883701"),  # 40*2+999 = 1079 -> 88 37
        ("2.100.3", "813403"),  # 180 -> 81 34 (was b4 03)
        ("1.3.6.1.2.1", "2b06010201"),
        ("1.0.9506.2.3", "28ca220203"),
        ("0.0.128", "0081" + "00"),
    ],
)
def test_encode_oid_content_matches_x690(oid, expected):
    from oida.fuzz.core.codecs.asn1 import ASN1Builder
    from oida.fuzz.primitives.asn1_blocks import encode_oid_content

    content = encode_oid_content(oid)
    assert content.hex() == expected
    # Agrees with the reference builder used elsewhere (TLV = 06 len content)
    ref = ASN1Builder().build_object_identifier([int(x) for x in oid.split(".")])
    assert ref == b"\x06" + bytes([len(content)]) + content
