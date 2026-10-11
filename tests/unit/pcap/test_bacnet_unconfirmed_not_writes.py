"""Only confirmed BACnet requests count as writes.

BACNET_WRITE_SERVICES holds confirmed-service choices, but the check also
matched unconfirmed requests with the same number (Who-Is is unconfirmed 8,
AddListElement confirmed 8), so a Who-Is broadcast raised WRITE and CONTROL
alerts.
"""

from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

FILTERED_PCAP = FIXTURES_ROOT / "bacnet" / "filtered_bacnet.pcap"
EXAMPLE_PCAP = FIXTURES_ROOT / "bacnet" / "cisagov_bacnet_example.pcap"


@requires_pyshark
def test_who_is_is_not_a_write(capsys):
    # tshark: 10 I-Am (unconfirmed 0) and 2 Who-Is (unconfirmed 8), no
    # confirmed request at all.
    _skip_unless_exists(FILTERED_PCAP)
    PcapScanner(str(FILTERED_PCAP), args={"protocols": "bacnet"}).run_scan()
    out = capsys.readouterr().out
    # Was "2 writes, 2 control" plus two WRITE and two CONTROL alerts.
    assert "BACNET: 12 interactions (12 req, 4 clients -> 3 servers) - 0 writes, 0 control" in out
    assert "BACNET WRITE" not in out


@requires_pyshark
def test_write_count_matches_confirmed_write_requests(capsys):
    # tshark: 120 confirmed ReinitializeDevice requests (type 0, service 20)
    # and no other confirmed write service; was 127.
    _skip_unless_exists(EXAMPLE_PCAP)
    PcapScanner(str(EXAMPLE_PCAP), args={"protocols": "bacnet"}).run_scan()
    out = capsys.readouterr().out
    assert "- 120 writes, 120 control -" in out
