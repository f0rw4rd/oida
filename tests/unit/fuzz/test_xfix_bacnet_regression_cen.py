"""ConfirmedEventNotification-Request baseline must carry every mandatory
field with spec-correct tags (ASHRAE 135 13.6), so dissectors do not flag
the unmutated request as malformed."""

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS


def _render_cen() -> bytes:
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
    fz = PROTOCOL_FUZZERS["bacnet"](config=config, connection_factory=MockConnectionFactory())
    node = next(
        n
        for n in fz.session.nodes.values()
        if getattr(n, "name", "") == "BACnet_Confirmed_Event_Notification"
    )
    return bytes(node.render())


def test_cen_body_has_mandatory_fields_and_sequence_timestamp():
    data = _render_cen()
    body = data[10:]  # BVLC(4) + NPDU(2) + confirmed APDU header(4)
    # [3] timeStamp CHOICE sequenceNumber = context tag 1 (0x19) in 3E..3F
    assert b"\x3e\x19\x01\x3f" in body
    # priority [5], eventType [6], notifyType [8] all present
    assert b"\x59" in body.split(b"\x3f", 1)[1]
    tail = body.split(b"\x3f", 1)[1]
    assert tail.startswith(b"\x49\x01\x59")
    assert b"\x69" in tail and b"\x89" in tail
