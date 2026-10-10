"""AMQP methods either peer may send take their direction from the port.

Basic.Ack (publisher confirms) and Channel.Close were always treated as
client requests, and Close-Ok as a server reply, so a broker confirming a
publish or closing a channel became a client and the publisher a broker.
Fixture (tshark): 10.0.0.5:40000 Basic.Publish and Channel.Close-Ok;
10.0.0.9:5672 Basic.Ack and Channel.Close.
"""

from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

ACK_CLOSE_PCAP = FIXTURES_ROOT / "amqp" / "oida_amqp_broker_ack_close.pcap"


@requires_pyshark
def test_broker_ack_and_close_are_broker_side(capsys):
    _skip_unless_exists(ACK_CLOSE_PCAP)
    PcapScanner(str(ACK_CLOSE_PCAP), args={"protocols": "amqp"}).run_scan()
    out = capsys.readouterr().out
    # Was "3 req, 2 clients -> 2 servers" and 4 devices.
    assert "AMQP: 4 interactions (2 req, 1 client -> 1 server)" in out
    assert "amqp: 2 devices" in out
