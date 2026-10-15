"""Outer framing/length fields must stay valid across every mutation.

The fuzzers below used to hard-code (or mis-size) the enclosing framing so a
real server dropped the frame before the targeted parser saw the mutated field.
These tests render the baseline plus real mutations and assert the OUTER
lengths equal the actual byte lengths.  Deliberate length-lie requests are not
asserted here.
"""

import itertools
import struct

import pytest
from boofuzz.mutation_context import MutationContext

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS

MAX_MUTATIONS = 60


def _build(proto: str, port: int, options: dict | None = None):
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=port,
        protocol_type=ProtocolType.TCP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    config.protocol_options.update(options or {})
    return PROTOCOL_FUZZERS[proto](config=config, connection_factory=MockConnectionFactory())


def _node(fz, name):
    return next(n for n in fz.session.nodes.values() if getattr(n, "name", "") == name)


def _renders(node, limit=MAX_MUTATIONS):
    """Default render followed by up to ``limit`` mutated renders."""
    yield "default", node.render()
    for mutation in itertools.islice(node.get_mutations(), limit):
        yield repr(mutation)[:80], node.render(MutationContext(mutation))


def _ber_len(data: bytes, pos: int):
    """Decode a BER definite length at pos -> (value, next_pos); assert it is valid."""
    first = data[pos]
    if first < 0x80:
        return first, pos + 1
    n = first & 0x7F
    assert 1 <= n <= 4, f"invalid BER length-of-length 0x{first:02x}"
    val = int.from_bytes(data[pos + 1 : pos + 1 + n], "big")
    assert val >= 0x80, "non-minimal BER length"
    return val, pos + 1 + n


def _expect_tlv(data: bytes, pos: int, tag: int):
    """Assert a TLV with ``tag`` starts at pos and its length fits; return (content_start, end)."""
    assert data[pos] == tag, f"expected tag 0x{tag:02x} at {pos}, got 0x{data[pos]:02x}"
    length, start = _ber_len(data, pos + 1)
    assert start + length <= len(data), f"TLV 0x{tag:02x} overruns frame"
    return start, start + length


# --------------------------------------------------------------------------
# TASE.2
# --------------------------------------------------------------------------
TASE2_ATTACKS = [
    "TASE2_BER_Length_Attack",
    "TASE2_ObjectName_Overflow",
    "TASE2_TransferSet_Malformed",
    "TASE2_InvokeID_Boundary",
    "TASE2_BilateralTable_Malformed",
    "TASE2_MMS_Service_Boundary",
]


def _assert_osi_data_frame(data: bytes):
    """TPKT | 02 f0 80 | 01 00 01 00 | 61 { 30 { 02 01 03  a0 { MMS } } } fully consistent."""
    assert data[:2] == b"\x03\x00"
    assert struct.unpack(">H", data[2:4])[0] == len(data), "TPKT length != frame length"
    assert data[4:7] == b"\x02\xf0\x80", "COTP DT missing"
    assert data[7:11] == b"\x01\x00\x01\x00", "session GT/DT missing"
    start, end = _expect_tlv(data, 11, 0x61)
    assert end == len(data), "presentation 0x61 length != remaining bytes"
    start, end = _expect_tlv(data, start, 0x30)
    assert end == len(data), "PDV-list 0x30 length != remaining bytes"
    assert data[start : start + 3] == b"\x02\x01\x03"
    start, end = _expect_tlv(data, start + 3, 0xA0)
    assert end == len(data), "single-ASN1-type [0] length != remaining bytes"
    assert end > start, "empty MMS body"


@pytest.mark.parametrize("name", TASE2_ATTACKS)
def test_tase2_attack_requests_reach_mms_layer(name):
    fz = _build("tase2", 102)
    node = _node(fz, name)
    n = 0
    for label, data in _renders(node):
        try:
            _assert_osi_data_frame(data)
        except AssertionError as exc:
            raise AssertionError(f"{name} [{label}]: {exc}") from exc
        n += 1
    assert n >= 3


# --------------------------------------------------------------------------
# MMS
# --------------------------------------------------------------------------
# Raw MMS-layer requests that previously had no TPKT/COTP/session/presentation
# at all, or a hard-coded TPKT length: the whole data-transfer stack must be
# valid and its lengths recomputed.
MMS_FULL_STACK = [
    "buffer_overflow",
    "large_pdu_overflow",
    "asn1_attacks",
    "nested_depth_attack",
    "invoke_id_attacks",
    "iec61850_attacks",
    "malformed_pdu",
    "pdu_type_boundary",
    "session_mgmt",
    "ber_tag_confusion",
    "MMS_DeleteNamedVariableList",
    "MMS_DefineNamedVariableList",
    "MMS_BitString_UnusedBits",
    "MMS_OctetString_Length_Lie",
    "MMS_Structured_Nesting",
]

# Requests that attack the COTP/session/presentation/ACSE layers themselves or
# send service fragments: only the TPKT length is asserted (it used to be a
# hard-coded constant that never matched the body).
MMS_TPKT_ONLY = [
    "cotp_invalid_tpdu",
    "cotp_connection_attacks",
    "session_invalid_spdu",
    "presentation_attacks",
    "acse_aarq_attacks",
    "acse_release_attacks",
    "acse_auth_aarq",
    "acse_auth_mechanisms",
    "acse_certificate_auth",
    "acse_auth_malformed",
    "MMS_Presentation_NormalMode",
    "MMS_BER_Length_OOB",
    "Quick_Service_Coverage",
    "write_overflow",
    "control_addcause_attack",
    "file_traversal_attack",
]


@pytest.fixture(scope="module")
def mms_fuzzer():
    return _build("mms", 102, {"enable_auth": True})


@pytest.mark.parametrize("name", MMS_FULL_STACK)
def test_mms_full_stack_requests_have_valid_outer_framing(mms_fuzzer, name):
    node = _node(mms_fuzzer, name)
    n = 0
    for label, data in _renders(node, limit=40):
        try:
            _assert_osi_data_frame(data)
        except AssertionError as exc:
            raise AssertionError(f"{name} [{label}]: {exc}") from exc
        n += 1
    assert n >= 1


@pytest.mark.parametrize("name", MMS_TPKT_ONLY)
def test_mms_layer_attack_requests_have_exact_tpkt_length(mms_fuzzer, name):
    node = _node(mms_fuzzer, name)
    for label, data in _renders(node, limit=40):
        assert data[:2] == b"\x03\x00", f"{name} [{label}]"
        assert struct.unpack(">H", data[2:4])[0] == len(data), (
            f"{name} [{label}]: TPKT {struct.unpack('>H', data[2:4])[0]} != {len(data)}"
        )


def test_mms_max_pdu_size_zero_does_not_crash():
    """max_pdu_size=0 used to encode as b'' and raise IndexError on pdu_bytes[0]."""
    from oida.fuzz.core.config import FuzzerConfig
    from oida.fuzz.protocols.mms import MMSFuzzer

    config = FuzzerConfig(
        target_ip="127.0.0.1", target_port=102, protocol_type=ProtocolType.TCP, enumerate=False
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    config.protocol_options["max_pdu_size"] = 0
    fz = MMSFuzzer(config=config, connection_factory=MockConnectionFactory())
    pdu = fz._create_initiate_request()
    # [0] localDetailCalling INTEGER 0 -> a0-less context tag 0x80, len 1, value 0
    assert pdu[0] == fz.PDU_INITIATE_REQUEST
    assert b"\x80\x01\x00" in pdu


# --------------------------------------------------------------------------
# SNMP
# --------------------------------------------------------------------------
# Requests whose POINT is a malformed BER length / message: asserted nowhere.
SNMP_DELIBERATE_LIES = {
    "SNMP_BER_LengthOfLength",
    "SNMP_BER_Truncated_Length",
    "SNMP_BER_Structured",
    "SNMPv2c_Malformed",
    "SNMPv2c_BER_LengthOfLength",
    "SNMPv2c_BER_Truncated_Length",
    "SNMPv2c_BER_Structured",
    "SNMPv3_BER_LengthOfLength",
    "SNMPv3_BER_Truncated_Length",
    "SNMPv3_BER_Structured",
    "SNMPv3_Malformed",
}


def _strict_ber_walk(data: bytes, start: int, end: int, depth: int = 0):
    """Strictly tile data[start:end] with definite-length, minimally-encoded BER TLVs.

    Recurses into constructed (bit 0x20) TLVs.  Raises AssertionError on a length
    that is invalid BER (indefinite, non-minimal, > 4 length octets), overruns its
    parent, or leaves trailing bytes.
    """
    pos = start
    while pos < end:
        assert end - pos >= 2, f"truncated TLV header at {pos}"
        tag = data[pos]
        first = data[pos + 1]
        if first < 0x80:
            length, body = first, pos + 2
        else:
            n = first & 0x7F
            assert 1 <= n <= 4, f"invalid BER length octet 0x{first:02x} at {pos + 1}"
            length = int.from_bytes(data[pos + 2 : pos + 2 + n], "big")
            assert length >= 0x80, f"non-minimal BER length at {pos + 1}"
            body = pos + 2 + n
        assert body + length <= end, f"TLV 0x{tag:02x}@{pos} len {length} overruns parent"
        if tag & 0x20 and depth < 16:
            _strict_ber_walk(data, body, body + length, depth + 1)
        pos = body + length
    assert pos == end


def _assert_snmp_well_formed(data: bytes):
    assert data[0] == 0x30
    _strict_ber_walk(data, 0, len(data))


def _snmp_nodes(fz):
    return [
        n
        for n in fz.session.nodes.values()
        if getattr(n, "name", "") and n.name not in SNMP_DELIBERATE_LIES and hasattr(n, "stack")
    ]


@pytest.mark.parametrize("proto", ["snmpv1", "snmpv2c", "snmpv3"])
def test_snmp_fuzzable_tlv_lengths_are_valid_ber(proto):
    fz = _build(proto, 161)
    nodes = _snmp_nodes(fz)
    assert len(nodes) >= 5
    for node in nodes:
        for label, data in _renders(node, limit=120):
            try:
                _assert_snmp_well_formed(data)
            except AssertionError as exc:
                raise AssertionError(f"{proto}/{node.name} [{label}]: {exc}") from exc


def test_snmpv2c_boundary_values_baseline_community_length_is_ber():
    """community "A"*255 must render as 04 81 ff, not the invalid single octet 04 ff."""
    fz = _build("snmpv2c", 161)
    data = _node(fz, "SNMPv2c_BoundaryValues").render()
    assert data[data.index(b"\x04\x81\xff") :][:3] == b"\x04\x81\xff"
    assert b"\x04\xff" not in data[:12]
    _assert_snmp_well_formed(data)


def test_snmpv1_community_256_length_is_ber_not_wrapped_byte():
    fz = _build("snmpv1", 161)
    data = _node(fz, "SNMP_Community_256Bytes").render()
    assert b"\x04\x82\x01\x00" + b"A" * 256 in data
    _assert_snmp_well_formed(data)


# --------------------------------------------------------------------------
# GOOSE
# --------------------------------------------------------------------------
# Requests that used a hard-coded header length (0x0040) and goosePdu length
# (48) placeholder.  Each keeps its own targeted attack value; only the outer
# header / goosePdu lengths must match the real bytes.
GOOSE_RECOMPUTED = [
    "GOOSE_NumDatSetEntries_Lie",
    "GOOSE_AllData_TypeConfusion",
    "GOOSE_StNum_SqNum_Boundary",
    "GOOSE_Ref_Identifier_Injection",
]

# goosePdu field tags (context [n], primitive 0x80+n, allData [11] constructed 0xab)
_GOOSE_TAGS = [0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0xAB]


def _goose_pdu_fields(data: bytes):
    """Validate eth/GOOSE header/goosePdu lengths; return {tag: value} of top-level fields."""
    assert data[12:14] == b"\x88\xb8"
    header_len = struct.unpack(">H", data[16:18])[0]
    assert header_len == len(data) - 14, f"GOOSE header length {header_len} != {len(data) - 14}"
    assert data[22] == 0x61, "goosePdu tag missing"
    start, end = _expect_tlv(data, 22, 0x61)
    assert end == len(data), f"goosePdu BER length ends at {end}, frame is {len(data)}"
    fields = {}
    pos = start
    while pos < end:
        tag = data[pos]
        assert tag in _GOOSE_TAGS, f"unexpected goosePdu tag 0x{tag:02x} at {pos}"
        s, e = _expect_tlv(data, pos, tag)
        assert e <= end
        fields[tag] = data[s:e]
        pos = e
    assert pos == end
    return fields


@pytest.mark.parametrize("name", GOOSE_RECOMPUTED)
def test_goose_outer_lengths_match_actual_bytes(name):
    fz = _build("goose", 0)
    node = _node(fz, name)
    n = 0
    for label, data in _renders(node, limit=60):
        if len(data) - 14 > 0xFFFF:
            continue  # the 16-bit GOOSE Length (and a 2-byte BER length) cannot represent it
        try:
            fields = _goose_pdu_fields(data)
        except AssertionError as exc:
            raise AssertionError(f"{name} [{label}]: {exc}") from exc
        # the targeted field is reachable: t[4] and everything after it parses
        assert 0x84 in fields and 0xAB in fields, f"{name} [{label}]: fields {sorted(fields)}"
        n += 1
    assert n >= 3


def test_goose_nds_lie_keeps_count_lie_but_frames_correctly():
    fz = _build("goose", 0)
    node = _node(fz, "GOOSE_NumDatSetEntries_Lie")
    counts = set()
    for _, data in _renders(node, limit=10):
        counts.add(_goose_pdu_fields(data)[0x8A])
    assert b"\x7f" in counts or b"\x00\xff" in counts or b"\xff\xff" in counts
