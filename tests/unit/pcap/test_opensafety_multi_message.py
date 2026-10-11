"""openSAFETY: one interaction per message, attributed to the sending node.

A SERCOS III frame often carries two SPDOs. In EK mode that made the layer a
list and get_field() joined the values ("0x06,0x06"), so the message type did
not parse; within one message opensafety.msg.node repeats for each node named
("0x0002,0x0001"), which parsed as SADR 0. Pinned on the SERCOS III trace
(tshark, per message: msg.type x msg.sender): 426 frames, 718 messages.
"""

from collections import Counter

from oida.pcap.opensafety import OpenSAFETYPassiveListener

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

PCAP = FIXTURES_ROOT / "opensafety" / "opensafety_sercosiii_trace.pcap"

# tshark -Y opensafety -T fields -e opensafety.msg.type -e opensafety.msg.sender
TSHARK = {
    ("SNMT", 1): 19,
    ("SNMT", 2): 10,
    ("SNMT", 3): 9,
    ("SPDO", 2): 292,
    ("SPDO", 3): 372,
    ("SSDO", 1): 8,
    ("SSDO", 2): 4,
    ("SSDO", 3): 4,
}


@requires_pyshark
def test_every_message_counted_and_attributed():
    import pyshark

    _skip_unless_exists(PCAP)
    listener = OpenSAFETYPassiveListener(interface="lo", timeout=1)
    cap = pyshark.FileCapture(
        str(PCAP), display_filter=OpenSAFETYPassiveListener.DISPLAY_FILTER, use_ek=True
    )
    try:
        for packet in cap:
            listener.process_packet(packet)
    finally:
        cap.close()

    seen = Counter((ix.details["message_type"], ix.details["sadr"]) for ix in listener.interactions)
    # Was 426 interactions, 292 typed "Unknown" and node 2's SPDOs lost.
    assert dict(seen) == TSHARK
