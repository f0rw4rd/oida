"""Regression test for OPCUA_State_Confusion MSG body structure.

The request rotates its Service_Id through session-required services
(Read/Browse/Write/Call/CreateSubscription/CloseSession) to probe the
no-session state-machine attack. boofuzz renders a Group's first value by
default, which here is OPCUAServiceIds.READ_REQUEST, so the non-mutated
baseline body must match the wire layout of a ReadRequest: MaxAge (Double),
TimestampsToReturn (enum), then the NodesToRead array count - not an
arbitrary pair of filler DWords.

Without the fix, the body after RequestHeader was two 0xFFFFFFFF DWords
("empty arrays") with no MaxAge/TimestampsToReturn fields at all. tshark's
opcua dissector, decoding the TypeId as ReadRequest, consumes those two
DWords as the 8-byte MaxAge double and then has no bytes left for the
required TimestampsToReturn/NodesToRead fields, so it flags the packet as
[Malformed Packet]. This test renders the baseline request and checks the
exact bytes OPC UA Part 6 requires for a ReadRequest body, which is what
keeps tshark happy (verified separately via the tshark validation suite).
"""

import struct

from oida.fuzz.protocols.opcua_constants import OPCUANodeIdTypes, OPCUAServiceIds
from tests.unit.fuzz.test_tshark_validation import _find_all_requests, _instantiate_fuzzer


def _render_state_confusion_body() -> bytes:
    session = _instantiate_fuzzer("opcua")
    for req_name, node in _find_all_requests(session):
        if req_name == "OPCUA_State_Confusion":
            return node.render()
    raise AssertionError("OPCUA_State_Confusion request not found in session graph")


def test_state_confusion_read_body_is_wellformed_read_request():
    payload = _render_state_confusion_body()

    # MSG header: MessageType(3) + IsFinal(1) + MessageSize(4)
    assert payload[0:3] == b"MSG"
    assert payload[3:4] == b"F"
    message_size = struct.unpack("<I", payload[4:8])[0]
    assert message_size == len(payload)

    body = payload[8:]
    # SecureChannelId, TokenId, SequenceNumber, RequestId: 4 x DWord
    offset = 16

    # Service_Id: NodeId (FourByte encoding) for the default Group value,
    # which must be READ_REQUEST's Encoding_DefaultBinary id.
    encoding_mask = body[offset]
    namespace = body[offset + 1]
    identifier = struct.unpack("<H", body[offset + 2 : offset + 4])[0]
    assert encoding_mask == OPCUANodeIdTypes.FOUR_BYTE
    assert namespace == 0
    assert identifier == OPCUAServiceIds.READ_REQUEST
    offset += 4

    # RequestHeader: null AuthenticationToken (TwoByte NodeId, 2 bytes)
    assert body[offset : offset + 2] == bytes([OPCUANodeIdTypes.TWO_BYTE, 0])
    offset += 2
    # Timestamp (QWord) + RequestHandle (DWord) + ReturnDiagnostics (DWord)
    offset += 8 + 4 + 4
    # AuditEntryId length (DWord, here 0 for the empty string carried)
    offset += 4
    # TimeoutHint (DWord)
    offset += 4
    # AdditionalHeader: null ExtensionObject (TwoByte NodeId + Encoding byte)
    assert body[offset : offset + 2] == bytes([OPCUANodeIdTypes.TWO_BYTE, 0])
    offset += 2
    assert body[offset] == 0x00
    offset += 1

    # ReadRequest service body: MaxAge (Double/8 bytes), TimestampsToReturn
    # (Int32 enum), NodesToRead array count (Int32). This is the part that
    # regressed: previously two unrelated 0xFFFFFFFF DWords sat here with
    # no MaxAge/TimestampsToReturn fields, leaving the dissector short of
    # bytes it needs for a ReadRequest and producing a malformed packet.
    max_age = struct.unpack("<d", body[offset : offset + 8])[0]
    offset += 8
    assert max_age == 0.0

    timestamps_to_return = struct.unpack("<i", body[offset : offset + 4])[0]
    offset += 4
    assert timestamps_to_return in (0, 1, 2, 3)

    nodes_to_read_count = struct.unpack("<i", body[offset : offset + 4])[0]
    offset += 4
    # An empty (count 0) or null (-1) array is spec-legal and needs no
    # ReadValueId entries to follow - the body must end right here.
    assert nodes_to_read_count in (0, -1)

    # No trailing bytes: the rendered body is exactly a well-formed,
    # fully-consumed ReadRequest.
    assert offset == len(body)
