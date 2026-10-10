"""EPL over UDP takes node IDs from the IPv4 addresses.

The EPL-over-UDP header has no source/destination node fields, so the
listener dropped every frame: 0 of the 64 in the Wireshark SDO/UDP sample.
tshark shows node 4 (192.168.98.4) driving SDO transfers to node 32
(192.168.100.32), including 3 WriteByIndex requests (frames 51, 59, 69).
"""

from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

SDO_UDP_PCAP = FIXTURES_ROOT / "powerlink" / "wireshark_epl_sdo_udp.cap"


@requires_pyshark
def test_epl_over_udp_is_not_dropped(capsys):
    _skip_unless_exists(SDO_UDP_PCAP)
    PcapScanner(str(SDO_UDP_PCAP), args={"protocols": "epl"}).run_scan()
    out = capsys.readouterr().out
    # Was no EPL summary at all (0 interactions, 0 devices).
    assert "EPL: 64 interactions (8 req, 1 client -> 1 server)" in out
    assert "EPL WRITE: node:4 -> EPL network (3 writes)" in out
    assert "epl: 2 devices" in out
