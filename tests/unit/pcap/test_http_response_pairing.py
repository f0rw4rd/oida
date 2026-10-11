"""HTTP responses pair with the request on their own connection, in order.

The pending request was one slot per (client, server, port), so a second
connection's request overwrote the first's and pipelined requests on one
connection overwrote each other: each response landed on the wrong URL.
Fixture: GET /a and GET /b on two connections from the same client
(tshark pairs /a with 200 and /b with 404), then GET /p1 and GET /p2
pipelined on a third, answered 301 then 500.
"""

from tests.unit.pcap.conftest import FIXTURES_ROOT, _get_listener_direct, requires_pyshark

PAIRING_PCAP = FIXTURES_ROOT / "http" / "oida_http_concurrent_pipelined.pcap"


@requires_pyshark
def test_each_response_lands_on_its_own_request():
    listener = _get_listener_direct(PAIRING_PCAP, "http")
    codes = {
        ep["path"]: ep["status_codes"] for eps in listener.get_url_map().values() for ep in eps
    }
    # Was /a {}, /b {200}, /p1 {}, /p2 {301}.
    assert codes == {
        "/a": {"200 OK": 1},
        "/b": {"404 Not Found": 1},
        "/p1": {"301 Moved Permanently": 1},
        "/p2": {"500 Internal Server Error": 1},
    }


def test_interim_100_continue_keeps_the_request_queued():
    from collections import deque

    from oida.pcap.http import HTTPPassiveListener

    class _Http:
        def __init__(self, code, desc):
            self.response_code = code
            self.response_code_desc = desc

    lst = HTTPPassiveListener(interface="lo", timeout=1)
    key = ("10.0.0.1", 40000, "10.0.0.2", 80)
    lst._pending_requests[key] = deque([("POST", "/up")])
    lst._process_http_response("10.0.0.2", "10.0.0.1", 80, _Http("100", "Continue"), 40000)
    assert list(lst._pending_requests[key]) == [("POST", "/up")]
    lst._process_http_response("10.0.0.2", "10.0.0.1", 80, _Http("201", "Created"), 40000)
    assert key not in lst._pending_requests
