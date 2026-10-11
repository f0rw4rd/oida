"""SIP: only a 4xx final answer to a pending INVITE rejects a call.

Any 4xx finalized the call as REJECTED, so the 487 Request Terminated that
follows a CANCEL turned a cancelled call into a rejected one, and a 407
digest challenge (answered by a fresh INVITE) was reported as a rejection
with an end time. Fixture (tshark): call "cancelcall" INVITE, 180, CANCEL,
200 (CANCEL), 487 (INVITE); call "authcall" INVITE, 407, INVITE, 200, ACK.
"""

from oida.pcap.sip import SIPPassiveListener

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

PCAP = FIXTURES_ROOT / "sip" / "oida_sip_cancel_and_challenge.pcap"


@requires_pyshark
def test_cancel_and_auth_challenge_are_not_rejections():
    import pyshark

    _skip_unless_exists(PCAP)
    listener = SIPPassiveListener(interface="lo", timeout=1)
    cap = pyshark.FileCapture(
        str(PCAP), display_filter=SIPPassiveListener.DISPLAY_FILTER, use_ek=True
    )
    try:
        for packet in cap:
            listener.process_packet(packet)
    finally:
        cap.close()

    # Was cancelcall "rejected"; authcall finalized as rejected at the 407.
    assert {cid: c.state.value for cid, c in listener.calls.items()} == {
        "cancelcall": "cancelled",
        "authcall": "in_call",
    }
    assert listener.calls["authcall"].end_time == ""
