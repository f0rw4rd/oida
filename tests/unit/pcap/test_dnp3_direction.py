"""DNP3 interaction direction: every function code >= 0x81 is outstation-sent.

The Secure Authentication "Authentication Response" (0x83) was tagged as a
request, so the outstation also showed up as a client. Pinned on the ITI
challenge/response capture: master 192.168.1.2 (port 49159) sends two
Authenticate Requests (0x20), outstation 192.168.1.1 (port 20000) answers
with two 0x83 (tshark).
"""

from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

AUTH_PCAP = FIXTURES_ROOT / "dnp3" / "iti_auth_change_session_keys.pcap"


@requires_pyshark
def test_auth_response_is_a_response(capsys):
    _skip_unless_exists(AUTH_PCAP)
    PcapScanner(str(AUTH_PCAP), args={"protocols": "dnp3"}).run_scan()
    out = capsys.readouterr().out
    # Was "4 req, 2 clients -> 2 servers" with 4 devices.
    assert "DNP3: 4 interactions (2 req, 1 client -> 1 server)" in out
    assert "dnp3: 2 devices" in out
