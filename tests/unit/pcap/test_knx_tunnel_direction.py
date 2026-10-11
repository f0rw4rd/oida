"""KNXnet/IP tunnel direction follows the sender's role, not the service type.

The gateway forwards bus telegrams to the client as its own
TUNNELING_REQUEST, and the client acknowledges them with TUNNELING_ACK. Both
were tagged by service type, so the gateway became the client of a second,
reversed session. Fixture (tshark): 10.0.0.5 ConnectReq, TunnelReq
(L_Data.req) and TunnelAck; 10.0.0.9 ConnectResp, TunnelAck and TunnelReq
(L_Data.ind); both ends on UDP 3671.
"""

from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

TUNNEL_PCAP = FIXTURES_ROOT / "knx" / "oida_knx_tunnel_both_ways.pcap"


@requires_pyshark
def test_gateway_indication_does_not_reverse_the_session(capsys):
    _skip_unless_exists(TUNNEL_PCAP)
    PcapScanner(str(TUNNEL_PCAP), args={"protocols": "knx"}).run_scan()
    out = capsys.readouterr().out
    # Was "3 req, 2 clients -> 2 servers" and 4 devices.
    assert "KNX: 6 interactions (3 req, 1 client -> 1 server)" in out
    assert "knx: 2 devices" in out
