"""ICMP-quoted HART-IP must reach the listener through the real pipeline.

The pipeline routes a packet only to listeners whose REQUIRED_LAYERS name one
of its top-level layers. An ICMP port-unreachable that quotes a HART-IP
datagram has hart_ip only nested inside icmp, so with REQUIRED_LAYERS =
("hart_ip",) the listener never saw it and the ICMP-embedded path was dead.
(test_hartip_review.py feeds packets to the listener directly and so could
not catch the routing.)

oida_hartip_hipserver_icmp_unreachable.pcapng is real traffic: hartip-py
against the FieldComm hipserver (5094) and hipflow HART 7 (5102) mocks, plus
two Session Initiate requests to closed UDP port 15999 answered by the
kernel with ICMP port unreachable. tshark: 20 frames, 2 of them
ip:icmp:ip:udp:hart_ip.
"""

from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

REAL = FIXTURES_ROOT / "hart" / "oida_hartip_hipserver_icmp_unreachable.pcapng"
CRAFTED = FIXTURES_ROOT / "hart" / "iti_hart_ip_icmp_unreachable.pcap"


def _rows(pcap, **args):
    _skip_unless_exists(pcap)
    results = PcapScanner(str(pcap), args={"protocols": "hartip", **args}).run_scan()
    (table,) = [t for t in results.get("tables", []) if "Protocol Interactions" in t["title"]]
    return table["rows"]


def _icmp_rows(rows):
    return [r for r in rows if "ICMP Error" in str(r)]


@requires_pyshark
def test_real_capture_records_both_icmp_quoted_requests():
    rows = _rows(REAL, decode_as="udp.port==5102,hart_ip;udp.port==15999,hart_ip")
    assert len(rows) == 20  # one per frame, matching tshark
    assert len(_icmp_rows(rows)) == 2


@requires_pyshark
def test_crafted_capture_records_the_icmp_quoted_request():
    rows = _rows(CRAFTED)
    assert len(_icmp_rows(rows)) == 1


PLAIN_ICMP = FIXTURES_ROOT / "icmp" / "zeek_icmp-ping.pcap"


@requires_pyshark
def test_plain_icmp_is_not_recorded_as_embedded_hartip():
    # REQUIRED_LAYERS includes "icmp" for routing, so the listener receives
    # every ICMP packet whenever the combined display filter lets ICMP through
    # (--stats, --assets, another ICMP-using listener). should_process_packet
    # must still reject ICMP that quotes no HART-IP, or every ping becomes an
    # "ICMP 8/0 (embedded HART-IP)" interaction.
    import pyshark

    from oida.pcap.hartip import HARTIPPassiveListener

    _skip_unless_exists(PLAIN_ICMP)
    listener = HARTIPPassiveListener(interface="lo", timeout=5)
    cap = pyshark.FileCapture(str(PLAIN_ICMP), use_ek=True, display_filter="icmp")
    try:
        seen = sum(1 for pkt in cap if listener._safe_process_packet(pkt) or True)
    finally:
        cap.close()
    assert seen > 0
    assert [i.summary for i in listener.interactions if "embedded HART-IP" in i.summary] == []
