"""MQTT: PUBLISH direction follows the sender, and every PDU in a frame counts.

The broker's PUBLISH to a subscriber was tagged a request, so the broker
also showed up as a client; and a TCP segment carrying PUBLISH + DISCONNECT
became one "UNKNOWN(3,14)" row. Pinned on zeek_mqtt.pcap (tshark): 19
frames, 20 control packets, 10 sent by 10.0.1.4 to 198.41.30.241:1883 and
10 by the broker, including 2 broker PUBLISH and one "3,14" frame.
"""

from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

PCAP = FIXTURES_ROOT / "mqtt" / "zeek_mqtt.pcap"


@requires_pyshark
def test_broker_publish_and_bundled_disconnect(capsys):
    _skip_unless_exists(PCAP)
    PcapScanner(str(PCAP), args={"protocols": "mqtt"}).run_scan()
    out = capsys.readouterr().out
    # Was "19 interactions (11 req, 2 clients -> 2 servers)".
    assert "MQTT: 20 interactions (10 req, 1 client -> 1 server)" in out
    assert "MQTT DISCONNECT 1" in out
    assert "UNKNOWN" not in out
