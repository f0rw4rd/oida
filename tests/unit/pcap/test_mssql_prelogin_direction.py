"""MSSQL Pre-Login direction follows the sender's role, not the TDS type.

The server answers a Pre-Login with another Pre-Login (tds.type 18 both
ways), so the reply was tagged a request and the server also showed up as
a client. Pinned on generated_mssql.pcap: client 10.0.0.50:49300, server
10.0.0.2:1433, one Pre-Login each way plus Login7 and LoginAck (tshark).
"""

from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

PCAP = FIXTURES_ROOT / "mssql" / "generated_mssql.pcap"


@requires_pyshark
def test_server_prelogin_reply_is_a_response(capsys):
    _skip_unless_exists(PCAP)
    PcapScanner(str(PCAP), args={"protocols": "mssql"}).run_scan()
    out = capsys.readouterr().out
    # Was "4 interactions (3 req, 2 clients -> 2 servers)" with 4 devices.
    assert "MSSQL: 4 interactions (2 req, 1 client -> 1 server)" in out
    assert "mssql: 2 devices" in out
