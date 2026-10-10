"""COTP interaction direction follows the sender's role, not the TPDU type.

DT (and DR, ER, ...) flow both ways, but every DT used to be tagged a
request, so the PLC's data replies counted as requests and the PLC also
showed up as a client. Pinned on the S7 PLC-status capture: tshark shows
1 CR and 144 DT to port 102, 1 CC and 72 DT from it.
"""

from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

S7_STATUS_PCAP = FIXTURES_ROOT / "cotp" / "s7comm_reading_plc_status.pcap"


@requires_pyshark
def test_plc_data_replies_are_responses(capsys):
    _skip_unless_exists(S7_STATUS_PCAP)
    PcapScanner(str(S7_STATUS_PCAP), args={"protocols": "cotp"}).run_scan()
    out = capsys.readouterr().out
    # Was "217 req, 2 clients -> 2 servers".
    assert "COTP: 218 interactions (145 req, 1 client -> 1 server)" in out
