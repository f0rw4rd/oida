"""IBM MQ channel segments take their direction from the port.

Segment types below 0x80 (INITIAL_DATA, HEARTBEAT, STATUS_DATA, ...) are
sent by both ends but were all tagged "response", so the client was
registered as a queue manager too. Fixture (tshark): 10.0.0.5:49700 and
10.0.0.9:1414 each send one HEARTBEAT request (CtlFlag1 0x01) and one
reply.
"""

from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

HEARTBEAT_PCAP = FIXTURES_ROOT / "ibmmq" / "oida_ibmmq_heartbeat_both_ways.pcap"


@requires_pyshark
def test_only_the_1414_side_is_a_queue_manager(capsys):
    _skip_unless_exists(HEARTBEAT_PCAP)
    PcapScanner(str(HEARTBEAT_PCAP), args={"protocols": "ibmmq"}).run_scan()
    out = capsys.readouterr().out
    # Was "0 req" with 4 devices (each IP as both client and QM).
    assert "IBMMQ: 4 interactions (2 req, 1 client -> 1 server)" in out
    assert "ibmmq: 2 devices" in out
