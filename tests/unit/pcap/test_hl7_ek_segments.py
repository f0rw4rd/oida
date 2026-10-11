"""HL7 messages are parsed from the EK segment list.

In EK output the hl7 layer only has hl7_hl7_segment / hl7_hl7_field, so the
MSH was never parsed and every message was recorded as a bare "HL7" with no
apps, type or PHI flag. Fixture (tshark): ADT^A01 from APP1 at 10.0.0.1, the
ACK^A01 from 10.0.0.2:2575, then two ADT^A01 messages in one TCP segment.
"""

from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

ADT_PCAP = FIXTURES_ROOT / "hl7" / "oida_hl7_adt_ack.pcap"


@requires_pyshark
def test_msh_is_parsed_from_ek_segments(capsys):
    _skip_unless_exists(ADT_PCAP)
    PcapScanner(str(ADT_PCAP), args={"protocols": "hl7"}).run_scan()
    out = capsys.readouterr().out
    # Was "HL7: 3 interactions (2 req, 1 client -> 1 server) - HL7 2": nothing
    # parsed, no PHI alert, and the two-message segment was one empty row.
    assert "HL7: 4 interactions (3 req, 1 client -> 1 server)" in out
    assert "ADT^A01 3" in out
    assert "HL7 PHI EXPOSURE: APP1 -> APP2 (10.0.0.1 -> 10.0.0.2)" in out


@requires_pyshark
def test_phi_alert_counts_only_messages_with_phi(capsys):
    # 3 ADT^A01 carry a PID segment; the ACK does not. The alert said 4.
    _skip_unless_exists(ADT_PCAP)
    PcapScanner(str(ADT_PCAP), args={"protocols": "hl7"}).run_scan()
    out = capsys.readouterr().out
    assert "PHI segments in 3 message(s)" in out
