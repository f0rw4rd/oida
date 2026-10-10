"""IEC 104 interaction direction follows the sender's role, not the frame type.

S/U frames and command-type ASDUs used to be tagged "request" whichever side
sent them, so the RTUs' ACKs and activation confirmations counted as requests
and every RTU also showed up as a client. Pinned on the ESET Industroyer2
capture: one attacker (10.9.9.9) driving three RTUs.
"""

from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

INDUSTROYER2_PCAP = FIXTURES_ROOT / "iec104" / "eset_industroyer2_sample1.pcap"


@requires_pyshark
def test_industroyer2_one_client_three_rtus(capsys):
    _skip_unless_exists(INDUSTROYER2_PCAP)
    PcapScanner(str(INDUSTROYER2_PCAP), args={"protocols": "iec104"}).run_scan()
    out = capsys.readouterr().out
    assert "IEC104: 303 interactions (151 req, 1 client -> 3 servers) - 212 control" in out
