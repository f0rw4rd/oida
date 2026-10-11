"""IOLinkScanner unit tests - dialect resolution and walk, no network.

The HTTP layer is stubbed at _post_iotcore/_get_rest so the walk logic,
dialect pinning, count clamping, and error vocabulary run for real.
"""

import pytest

from oida.protocols.iolink import scanner as scanner_mod
from oida.protocols.iolink.scanner import IOLinkScanner


def _scanner(flavor="auto", answers=None, rest_answers=None):
    s = IOLinkScanner({"rhost": "127.0.0.1"})
    s.configure("127.0.0.1", 80, 5, flavor)
    # Default: a 4-port master with ports 1/3 connected (mirrors the mock).
    iotcore = answers if answers is not None else {}
    rest = rest_answers if rest_answers is not None else {}
    s._post_iotcore = lambda adr, cid=1: iotcore.get(adr)  # type: ignore[method-assign]
    s._get_rest = lambda adr: rest.get(adr)  # type: ignore[method-assign]
    return s, iotcore, rest


def _master_answers():
    """Full iotcore answer set for a 4-port master, ports 1/3 connected."""
    a = {"/iolinkmaster/port/count": 4}
    for n, status in ((1, 5), (2, 0), (3, 5), (4, 0)):
        a[f"/iolinkmaster/port[{n}]/status"] = status
    dev1 = {
        "vendorid": 260,
        "productid": 1246,
        "productname": "VVB001 distance sensor",
        "serialnumber": "2024-AB-0117",
    }
    dev3 = {
        "vendorid": 278,
        "productid": 4711,
        "productname": "BNI0057 pressure sensor",
        "serialnumber": "B-773411",
    }
    for n, dev in ((1, dev1), (3, dev3)):
        for k, v in dev.items():
            a[f"/iolinkmaster/port[{n}]/iolinkdevice/{k}/getdata"] = v
        a[f"/iolinkmaster/port[{n}]/iolinkdevice/pdin/getdata"] = 1234
    return a


class TestDialect:
    def test_iotcore_pinned(self):
        s, a, _ = _scanner("iotcore", answers=_master_answers())
        doc = s.probe()
        assert doc["flavor"] == "iotcore"
        assert doc["port_count"] == 4
        assert doc["connected"] == 2

    def test_rest_pinned(self):
        rest = _master_answers()
        s, _, _ = _scanner("rest", rest_answers=rest)
        doc = s.probe()
        assert doc["flavor"] == "rest"
        assert doc["connected"] == 2

    def test_auto_falls_through_to_rest(self):
        # iotcore POST mismatches (raise) -> auto must fall through to GET.
        rest = _master_answers()
        s = IOLinkScanner({"rhost": "127.0.0.1"})
        s.configure("127.0.0.1", 80, 5, "auto")

        def mismatch(adr, cid=1):
            raise scanner_mod._DialectMismatch("POST / -> HTTP 405")

        s._post_iotcore = mismatch  # type: ignore[method-assign]
        s._get_rest = lambda adr: rest.get(adr)  # type: ignore[method-assign]
        doc = s.probe()
        assert doc["flavor"] == "rest"
        assert doc["connected"] == 2

    def test_auto_falls_through_on_html_200(self):
        # A rest-style master behind a catch-all web app answers POST / with
        # 200 + HTML: not a 404/405, but json parsing fails. auto must treat
        # that as a dialect miss and try GET, not abort (review finding).
        import json

        rest = _master_answers()
        s = IOLinkScanner({"rhost": "127.0.0.1"})
        s.configure("127.0.0.1", 80, 5, "auto")

        def html_200(adr, cid=1):
            raise json.JSONDecodeError("Expecting value", "<html>...", 0)

        s._post_iotcore = html_200  # type: ignore[method-assign]
        s._get_rest = lambda adr: rest.get(adr)  # type: ignore[method-assign]
        doc = s.probe()
        assert doc["flavor"] == "rest"
        assert doc["connected"] == 2

    def test_auto_falls_through_on_http_error(self):
        # 5xx on POST is equally "not an IoT Core endpoint here".
        rest = _master_answers()
        s = IOLinkScanner({"rhost": "127.0.0.1"})
        s.configure("127.0.0.1", 80, 5, "auto")

        def server_error(adr, cid=1):
            import requests

            raise requests.exceptions.HTTPError("500 Server Error")

        s._post_iotcore = server_error  # type: ignore[method-assign]
        s._get_rest = lambda adr: rest.get(adr)  # type: ignore[method-assign]
        doc = s.probe()
        assert doc["flavor"] == "rest"

    def test_iotcore_pinned_keeps_parse_error(self):
        # The fallthrough is an auto-mode courtesy; a pinned iotcore flavor
        # must surface the parse error, not silently switch dialects.
        s = IOLinkScanner({"rhost": "127.0.0.1"})
        s.configure("127.0.0.1", 80, 5, "iotcore")

        def html_200(adr, cid=1):
            import json

            raise json.JSONDecodeError("Expecting value", "<html>...", 0)

        s._post_iotcore = html_200  # type: ignore[method-assign]
        with pytest.raises(ValueError):
            s.probe()

    def test_auto_pins_iotcore_after_first_answer(self):
        s, a, rest = _scanner("auto", answers=_master_answers(), rest_answers={})
        doc = s.probe()
        assert doc["flavor"] == "iotcore"
        assert s.flavor == "iotcore"


class TestWalk:
    def test_port_count_clamped(self):
        # A hostile "count": 10**9 must not drive the walk - it clamps to 16
        # and walks exactly 16 ports (missing statuses read as None/absent).
        a = {"/iolinkmaster/port/count": 10**9}
        a["/iolinkmaster/port[1]/status"] = 5
        s = IOLinkScanner({"rhost": "127.0.0.1"})
        s.configure("127.0.0.1", 80, 5, "iotcore")
        s._post_iotcore = lambda adr, cid=1: a.get(adr)  # type: ignore[method-assign]
        doc = s.probe()
        assert doc["port_count"] == 16
        assert len(doc["ports"]) == 16

    def test_non_numeric_count_refused(self):
        s, a, _ = _scanner("iotcore", answers={"/iolinkmaster/port/count": "many"})
        with pytest.raises(ValueError, match="non-numeric"):
            s.probe()

    def test_disconnected_port_skips_device_reads(self):
        a = _master_answers()
        # Port 1 disconnected: status 0 -> no device walks for it.
        a["/iolinkmaster/port[1]/status"] = 0
        a.pop("/iolinkmaster/port[1]/iolinkdevice/vendorid/getdata")
        s = IOLinkScanner({"rhost": "127.0.0.1"})
        s.configure("127.0.0.1", 80, 5, "iotcore")
        s._post_iotcore = lambda adr, cid=1: a.get(adr)  # type: ignore[method-assign]
        doc = s.probe()
        port1 = [p for p in doc["ports"] if p["port"] == 1][0]
        assert port1["connected"] is False
        assert "device" not in port1

    def test_device_identity_collected(self):
        s, a, _ = _scanner("iotcore", answers=_master_answers())
        doc = s.probe()
        port3 = [p for p in doc["ports"] if p["port"] == 3][0]
        assert port3["device"]["vendorid"] == 278
        assert port3["device"]["serialnumber"] == "B-773411"
        assert port3["device"]["pdin"] == 1234

    def test_not_found_reads_are_none(self):
        a = _master_answers()
        a["/iolinkmaster/port[3]/iolinkdevice/serialnumber/getdata"] = None
        s = IOLinkScanner({"rhost": "127.0.0.1"})
        s.configure("127.0.0.1", 80, 5, "iotcore")
        s._post_iotcore = lambda adr, cid=1: a.get(adr)  # type: ignore[method-assign]
        doc = s.probe()
        port3 = [p for p in doc["ports"] if p["port"] == 3][0]
        assert "serialnumber" not in port3["device"]

    def test_error_code_raises(self):
        s = IOLinkScanner({"rhost": "127.0.0.1"})
        s.configure("127.0.0.1", 80, 5, "iotcore")

        def boom(adr, cid=1):
            raise ValueError("iolink code 500 for /iolinkmaster/port/count")

        s._post_iotcore = boom  # type: ignore[method-assign]
        with pytest.raises(ValueError, match="code 500"):
            s.probe()


class TestScannerMetadata:
    def test_protocol_name_and_port(self):
        s = IOLinkScanner({"rhost": "127.0.0.1"})
        assert s.get_protocol_name() == "iolink"
        assert s.get_default_port() == 80

    def test_base_scanner_surface(self):
        s = IOLinkScanner({"rhost": "127.0.0.1"})
        s.configure("127.0.0.1", 8085, 5, "auto")
        assert s.base_url == "http://127.0.0.1:8085"
