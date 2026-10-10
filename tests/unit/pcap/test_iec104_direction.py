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
    assert "IEC104: 303 interactions (151 req, 1 client -> 3 servers)" in out


@requires_pyshark
def test_industroyer2_control_count_matches_commands_sent(capsys):
    # tshark: 40 C_DC_NA_1 + 28 C_SC_NA_1 + 3 C_IC_NA_1 activations from
    # 10.9.9.9 = 71. The outstation's actcon/actterm echoes are not commands;
    # counting them made this 212. S-frame ACKs stay out of the ranking.
    _skip_unless_exists(INDUSTROYER2_PCAP)
    PcapScanner(str(INDUSTROYER2_PCAP), args={"protocols": "iec104"}).run_scan()
    out = capsys.readouterr().out
    assert (
        "IEC104: 303 interactions (151 req, 1 client -> 3 servers) - 71 control"
        " - C_DC_NA_1 40, C_SC_NA_1 28, C_IC_NA_1 3, 9 other"
    ) in out
    assert "IEC104 CONTROL: 10.9.9.9 -> 10.1.1.1 (45 control commands)" in out
