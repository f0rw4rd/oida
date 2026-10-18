"""Regression tests for round-2 review findings on the BACnet fuzzer:

1. Read-path requests (ReadProperty, ReadObjectList, the three boundary
   tests, NPDU_Control_Fuzz and BVLL_Length_Desync) must use the same
   4-octet confirmed-request APDU header ([type/flags][max-segs/max-resp]
   [invoke-id][service-choice]) as the write/CVE-targeted requests, not the
   3-octet layout that reads the object-id context tag as the service
   choice and loses the object-id's own tag.
2. enable_write must gate every state-changing confirmed/unconfirmed
   service, including CreateObject, DeviceCommunicationControl-with-
   password and the unconfirmed TimeSynchronization probe folded into
   BACnet_Quick_Coverage_Unconfirmed's Service_Choice Group -- not just
   the plainly-named write/DCC/TimeSync requests.
3. AtomicReadFile/AtomicWriteFile-Request must APPLICATION-tag
   fileIdentifier (12), fileStartPosition (3) and requestedOctetCount (2),
   not context-tag them -- a context tag drops the application tag number
   the decoder keys on, and the original static octet-count tag byte
   (0x25) declared "extended length follows", silently eating the next
   byte as a length instead of carrying the fuzzed value.

These assert on the RENDERED BYTES of the real boofuzz Request objects
produced by the BACnet fuzzer, never on source text.
"""

from __future__ import annotations

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS
from oida.fuzz.protocols.bacnet import BACnetServiceCodes


def _make_fuzzer(**protocol_options):
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=47808,
        protocol_type=ProtocolType.UDP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    config.protocol_options = protocol_options
    return PROTOCOL_FUZZERS["bacnet"](config=config, connection_factory=MockConnectionFactory())


def _node(fz, name):
    return next(n for n in fz.session.nodes.values() if getattr(n, "name", "") == name)


def _group(request, name):
    for n in request.walk():
        if getattr(n, "name", None) == name:
            return n
    raise AssertionError(f"Group {name!r} not found in request {request.name!r}")


# ---------------------------------------------------------------------------
# 1. Read-path confirmed-request APDU header must be 4 octets
# ---------------------------------------------------------------------------


def test_read_property_apdu_header_is_four_octets_and_service_matches():
    fz = _make_fuzzer()
    data = _node(fz, "BACnet_Read_Property").render()
    # BVLC(4) + NPDU(2) = 6, then [flags][max-segs/resp][invoke][service]
    header = data[6:10]
    assert header[0] == 0x00  # Confirmed-REQ, flags
    assert header[3] == BACnetServiceCodes.READ_PROPERTY
    # The object-id context tag (0x0C) must follow the header intact, not
    # be consumed as the service-choice byte.
    assert data[10] == 0x0C


def test_read_object_list_apdu_header_is_four_octets_and_service_matches():
    fz = _make_fuzzer()
    data = _node(fz, "BACnet_Read_Object_List").render()
    header = data[6:10]
    assert header[0] == 0x00
    assert header[3] == BACnetServiceCodes.READ_PROPERTY
    assert data[10] == 0x0C


def test_object_id_boundary_header_is_four_octets():
    fz = _make_fuzzer()
    data = _node(fz, "BACnet_Object_ID_Boundary").render()
    header = data[6:10]
    assert header[0] == 0x00
    assert header[3] == BACnetServiceCodes.READ_PROPERTY
    assert data[10] == 0x0C


def test_property_id_boundary_header_is_four_octets():
    fz = _make_fuzzer()
    data = _node(fz, "BACnet_Property_ID_Boundary").render()
    header = data[6:10]
    assert header[0] == 0x00
    assert header[3] == BACnetServiceCodes.READ_PROPERTY
    assert data[10] == 0x0C


def test_apdu_type_boundary_header_is_four_octets_and_length_matches():
    fz = _make_fuzzer()
    node = _node(fz, "BACnet_APDU_Type_Boundary")
    data = node.render()
    import struct

    declared = struct.unpack(">H", data[2:4])[0]
    assert declared == len(data)
    header = data[6:10]
    assert header[0] == 0x00  # default/original Group value
    assert header[3] == BACnetServiceCodes.READ_PROPERTY
    assert data[10] == 0x0C


def test_npdu_control_fuzz_apdu_payload_has_four_octet_header():
    fz = _make_fuzzer()
    data = _node(fz, "BACnet_NPDU_Control_Fuzz").render()
    # BVLC(4) + NPDU_Version(1) + NPDU_Control(1) = 6
    header = data[6:10]
    assert header[0] == 0x00
    assert header[3] == BACnetServiceCodes.READ_PROPERTY
    assert data[10] == 0x0C


def test_bvll_length_desync_apdu_header_is_four_octets():
    fz = _make_fuzzer()
    data = _node(fz, "BACnet_BVLL_Length_Desync").render()
    # BVLC header here is 4 bytes even though BVLL_Length itself is the
    # (deliberately mutated) field under test; the APDU right after NPDU
    # must still be the correct 4-octet confirmed-request header.
    header = data[6:10]
    assert header[0] == 0x00
    assert header[3] == BACnetServiceCodes.READ_PROPERTY
    assert data[10] == 0x0C


# ---------------------------------------------------------------------------
# 2. enable_write must gate every state-changing service
# ---------------------------------------------------------------------------


def test_create_object_not_connected_by_default():
    fz = _make_fuzzer()
    names = {n.name for n in fz.session.nodes.values()}
    assert "BACnet_Create_Object" not in names


def test_create_object_connected_with_enable_write():
    fz = _make_fuzzer(enable_write=True)
    names = {n.name for n in fz.session.nodes.values()}
    assert "BACnet_Create_Object" in names


def test_dcc_with_password_requires_enable_write_not_just_enable_auth():
    fz = _make_fuzzer(enable_auth=True)
    names = {n.name for n in fz.session.nodes.values()}
    assert "BACnet_DCC_With_Password" not in names


def test_dcc_with_password_connected_with_enable_write_and_enable_auth():
    fz = _make_fuzzer(enable_auth=True, enable_write=True)
    names = {n.name for n in fz.session.nodes.values()}
    assert "BACnet_DCC_With_Password" in names


def test_quick_coverage_unconfirmed_time_sync_gated_by_enable_write():
    fz = _make_fuzzer()
    node = _node(fz, "BACnet_Quick_Coverage_Unconfirmed")
    group = _group(node, "Service_Choice")
    rendered_values = set(group.values)
    assert bytes([BACnetServiceCodes.TIME_SYNCHRONIZATION]) not in rendered_values


def test_quick_coverage_unconfirmed_time_sync_present_with_enable_write():
    fz = _make_fuzzer(enable_write=True)
    node = _node(fz, "BACnet_Quick_Coverage_Unconfirmed")
    group = _group(node, "Service_Choice")
    rendered_values = set(group.values)
    assert bytes([BACnetServiceCodes.TIME_SYNCHRONIZATION]) in rendered_values


# ---------------------------------------------------------------------------
# 3. AtomicFile request must APPLICATION-tag file id / start / octet count
# ---------------------------------------------------------------------------


def test_atomic_file_uses_application_tags_not_context_tags():
    fz = _make_fuzzer(enable_write=True)
    data = _node(fz, "BACnet_AtomicFile_Payload").render()
    # BVLC(4) + NPDU(2) + confirmed APDU header(4) = 10
    body = data[10:]
    # fileIdentifier: APPLICATION tag 12 (BACnetObjectIdentifier), LVT=4 ->
    # 0xC4, not the context tag 0xC4 would be confused with (0x0C).
    assert body[0] == 0xC4
    assert body[1:5] == b"\x02\x80\x00\x01"  # File type 10, instance 1
    assert body[5] == 0x0E  # stream-access opening tag [0], unchanged
    # fileStartPosition: APPLICATION tag 3 (Signed Integer), LVT=1 -> 0x31,
    # not the context tag 0x09 it was wrongly encoded as.
    assert body[6] == 0x31
    # requestedOctetCount: APPLICATION tag 2 (Unsigned), LVT=1 -> 0x21, not
    # 0x25 (app tag 2, LVT=5 "extended length follows", which eats the next
    # byte -- the fuzzed octet-count value -- as a length octet instead).
    assert body[8] == 0x21


def test_atomic_file_octet_count_tag_does_not_declare_extended_length():
    """0x25 means app-tag 2 with LVT=5 (extended length follows): the byte
    meant to carry the fuzzed octet-count value is instead consumed as a
    length octet. The fix must not reintroduce that encoding at this
    position."""
    fz = _make_fuzzer(enable_write=True)
    data = _node(fz, "BACnet_AtomicFile_Payload").render()
    body = data[10:]
    assert body[8] != 0x25
