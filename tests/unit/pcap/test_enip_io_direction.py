"""ENIP implicit I/O direction follows the sender's role, not a constant.

Class-1 I/O frames flow both ways on UDP 2222 but were all tagged "request",
so the scanner and the adapter each showed up as a client of the other.
"""

from oida.pcap.enip import EtherNetIPPassiveListener
from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

NDPI_IO_PCAP = FIXTURES_ROOT / "enip" / "ndpi_cip_io.pcap"
CISAGOV_PCAP = FIXTURES_ROOT / "enip" / "cisagov_enip_cip_example.pcap"


@requires_pyshark
def test_io_pair_has_one_client(capsys):
    # tshark: 2 frames 192.168.5.62 -> .50 and 2 back, all UDP 2222 <-> 2222.
    _skip_unless_exists(NDPI_IO_PCAP)
    PcapScanner(str(NDPI_IO_PCAP), args={"protocols": "enip"}).run_scan()
    out = capsys.readouterr().out
    # Was "4 req, 2 clients -> 2 servers".
    assert "ENIP: 4 interactions (2 req, 1 client -> 1 server)" in out


@requires_pyshark
def test_io_pairs_do_not_double_the_client_count(capsys):
    # tshark: 368 I/O frames .1.24 -> .1.22 and 30 back; the explicit
    # sessions are 192.168.10.105 -> .120 and 10.1.1.167 -> .164.
    _skip_unless_exists(CISAGOV_PCAP)
    PcapScanner(str(CISAGOV_PCAP), args={"protocols": "enip"}).run_scan()
    out = capsys.readouterr().out
    # Was "667 req, 4 clients -> 4 servers".
    assert "ENIP: 934 interactions (637 req, 3 clients -> 3 servers)" in out


def test_io_direction_follows_the_explicit_session():
    lst = EtherNetIPPassiveListener(interface="lo", timeout=1)
    # A Forward_Open from the scanner registers it as the session client.
    lst.sessions[("10.0.0.1", "10.0.0.2")] = object()
    assert lst._io_direction("10.0.0.1", "10.0.0.2", 2222, 2222, "f") == "request"
    assert lst._io_direction("10.0.0.2", "10.0.0.1", 2222, 2222, "f") == "response"
    # T->O to a multicast group comes from the target.
    assert lst._io_direction("10.0.0.9", "239.192.1.1", 2222, 2222, "g") == "response"
