"""Encrypted TLS records take their direction from the sender's role.

D8: records with no handshake type (ApplicationData, encrypted alerts,
encrypted Finished, ChangeCipherSpec) were all hard-coded "response", so a
client's encrypted alert to :443 counted as a server reply. tshark on
zeek_missing-intermediate.pcap: of the 6 such records, 3 go to tcp/443 and
3 come from it.
"""

from collections import Counter

from oida.pcap.tls import TLSPassiveListener

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

PCAP = FIXTURES_ROOT / "tls" / "zeek_missing-intermediate.pcap"
_ENCRYPTED = {"TLS ChangeCipherSpec", "TLS EncryptedAlert", "TLS EncryptedHandshake"}


@requires_pyshark
def test_encrypted_records_follow_server_port():
    import pyshark

    _skip_unless_exists(PCAP)
    listener = TLSPassiveListener(interface="lo", timeout=1)
    cap = pyshark.FileCapture(
        str(PCAP), display_filter=TLSPassiveListener.DISPLAY_FILTER, use_ek=True
    )
    try:
        for packet in cap:
            listener.process_packet(packet)
    finally:
        cap.close()

    seen = Counter(
        (ix.direction, ix.dst_port == 443)
        for ix in listener.interactions
        if ix.operation in _ENCRYPTED
    )
    assert seen == {("request", True): 3, ("response", False): 3}
