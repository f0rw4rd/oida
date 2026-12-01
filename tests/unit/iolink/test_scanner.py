"""IOLinkScanner unit tests against the documented ifm IoT Core API.

Request/response shapes come from the ifm AL1331 operating instructions
80284124/03 (10/2021), chapter 9.2:
- p.36: POST {"code": "request", "cid": N, "adr": "data_point/service"},
  return {"cid": N, "data": {...}, "code": diag_code}.
- p.37: diagnostic codes; 503 = "no IO-Link device at IO-Link port"; no 404.
- p.39, p.126: gettree with data {"adr", "level"} returns
  {"identifier", "type", "subs": [...]}.
- p.49, p.54: iolinkmaster/port[n]/iolinkdevice/{status, vendorid,
  deviceid, productname, serial, pdin}; pdin is a hex string ("03C9").
- p.55, p.57: deviceinfo/* and devicetag/applicationtag.

requests.post is replaced by an in-memory IoT Core master, so the
envelope parsing, code handling and the walk run for real; no network.
"""

import json

import pytest
import requests

from oida.protocols.iolink import scanner as scanner_mod
from oida.protocols.iolink.scanner import IOLinkError, IOLinkScanner

pytestmark = pytest.mark.core


class FakeResponse:
    def __init__(self, body, status_code=200):
        self.text = body if isinstance(body, str) else json.dumps(body)
        self.content = self.text.encode()
        self.status_code = status_code
        self.url = "http://127.0.0.1:80/"

    def iter_content(self, chunk_size=1):
        for i in range(0, len(self.content), chunk_size):
            yield self.content[i : i + chunk_size]

    def close(self):
        pass


def _subtree(identifier, sub_ids):
    # gettree return shape, manual p.39
    return {
        "identifier": identifier,
        "type": "structure",
        "subs": [{"identifier": s, "type": "structure"} for s in sub_ids],
    }


class FakeIoTCore:
    """In-memory master answering documented envelopes.

    ``points`` maps a data point (no leading slash, no service) to
    (code, value). Unknown data points answer 400 (bad request).
    """

    def __init__(self, points=None, port_ids=("port[1]", "port[2]", "port[3]", "port[4]")):
        self.points = dict(points if points is not None else documented_master())
        self.port_ids = port_ids
        self.requests = []
        self.gettree_code = 200

    def post(self, url, json=None, timeout=None, stream=False):  # noqa: A002 - requests signature
        self.requests.append((url, json))
        cid = json["cid"]
        adr = json["adr"].strip("/")
        if adr == "gettree":
            if self.gettree_code != 200:
                return FakeResponse({"cid": cid, "code": self.gettree_code})
            sub = (json.get("data") or {}).get("adr")
            assert sub == "iolinkmaster"
            return FakeResponse(
                {"cid": cid, "data": _subtree("iolinkmaster", self.port_ids), "code": 200}
            )
        if not adr.endswith("/getdata"):
            return FakeResponse({"cid": cid, "code": 400})
        code, value = self.points.get(adr[: -len("/getdata")], (400, None))
        if code == 200:
            return FakeResponse({"cid": cid, "data": {"value": value}, "code": 200})
        return FakeResponse({"cid": cid, "code": code})


def documented_master():
    """4-port master; ports 1/3 carry devices, ports 2/4 answer 503."""
    pts = {
        "deviceinfo/vendor": (200, "ifm electronic gmbh"),
        "deviceinfo/productcode": (200, "AL1331"),
        "deviceinfo/serialnumber": (200, "000174210147"),
        "deviceinfo/hwrevision": (200, "AB"),
        "deviceinfo/revision": (200, "3.1.11"),
        # manual p.35 GET example answers "AL1331" for the application tag
        "devicetag/applicationtag": (200, "AL1331"),
    }
    devices = {
        1: {"vendorid": 310, "deviceid": 1342, "productname": "VVB001", "serial": "000008512993"},
        3: {"vendorid": 310, "deviceid": 1046, "productname": "TN2531", "serial": "000174210147"},
    }
    for n in range(1, 5):
        base = f"iolinkmaster/port[{n}]/iolinkdevice"
        dev = devices.get(n)
        pts[f"{base}/status"] = (200, 2 if dev else 0)
        for key in ("vendorid", "deviceid", "productname", "serial", "pdin"):
            if dev is None:
                pts[f"{base}/{key}"] = (503, None)
            elif key == "pdin":
                pts[f"{base}/{key}"] = (200, "03C9")
            else:
                pts[f"{base}/{key}"] = (200, dev[key])
    return pts


@pytest.fixture
def master(monkeypatch):
    fake = FakeIoTCore()
    monkeypatch.setattr(requests, "post", fake.post)
    return fake


def _scanner():
    s = IOLinkScanner({"rhost": "127.0.0.1"})
    s.configure("127.0.0.1", 80, 5)
    return s


class TestRequestShape:
    def test_post_envelope_to_root(self, master):
        # p.36: POST to the device with code/cid/adr; adr = data_point/service
        _scanner().probe()
        url, body = master.requests[0]
        assert url == "http://127.0.0.1:80/"
        assert body["code"] == "request"
        assert isinstance(body["cid"], int)

    def test_every_read_carries_a_service(self, master):
        # p.38: services act on elements; a bare data point is no request.
        _scanner().probe()
        for _, body in master.requests:
            adr = body["adr"]
            assert adr.endswith("/getdata") or adr == "/gettree", adr

    def test_no_invented_paths(self, master):
        # Neither a port-count data point nor port[n]/status exists in the
        # documented tree (p.54, p.113-114).
        _scanner().probe()
        adrs = [b["adr"] for _, b in master.requests]
        assert not any("port/count" in a for a in adrs)
        assert not any(a.endswith("]/status") or "]/status/" in a for a in adrs)

    def test_device_datapoints_are_documented(self, master):
        _scanner().probe()
        adrs = {b["adr"] for _, b in master.requests}
        for key in ("status", "vendorid", "deviceid", "productname", "serial", "pdin"):
            assert f"/iolinkmaster/port[1]/iolinkdevice/{key}/getdata" in adrs

    def test_ports_come_from_gettree(self, master):
        _scanner().probe()
        gettree = [b for _, b in master.requests if b["adr"] == "/gettree"]
        assert gettree and gettree[0]["data"] == {"adr": "iolinkmaster", "level": 1}


class TestWalk:
    def test_documented_master_inventory(self, master):
        doc = _scanner().probe()
        assert doc["dialect"] == "iotcore"
        assert doc["port_count"] == 4
        assert doc["connected"] == 2
        port1 = doc["ports"][0]
        assert port1["device"] == {
            "vendorid": 310,
            "deviceid": 1342,
            "productname": "VVB001",
            "serial": "000008512993",
            "pdin": "03C9",
        }

    def test_master_identity(self, master):
        doc = _scanner().probe()
        assert doc["master"]["productcode"] == "AL1331"
        assert doc["master"]["vendor"] == "ifm electronic gmbh"
        assert doc["master"]["serialnumber"] == "000174210147"
        assert doc["master"]["applicationtag"] == "AL1331"

    def test_port_without_device_503(self, master):
        # p.37: 503 "no IO-Link device at IO-Link port" is not an error.
        doc = _scanner().probe()
        port2 = doc["ports"][1]
        assert port2["port"] == 2
        assert port2["connected"] is False
        assert "device" not in port2
        # pdin is not read for an empty port
        adrs = [b["adr"] for _, b in master.requests]
        assert "/iolinkmaster/port[2]/iolinkdevice/pdin/getdata" not in adrs

    def test_status_503_on_empty_port(self, master):
        master.points["iolinkmaster/port[4]/iolinkdevice/status"] = (503, None)
        doc = _scanner().probe()
        assert doc["ports"][3] == {"port": 4, "connected": False, "status": None}

    def test_port_count_follows_tree(self, master):
        master.port_ids = ("port[1]", "port[2]")
        doc = _scanner().probe()
        assert [p["port"] for p in doc["ports"]] == [1, 2]

    def test_hostile_tree_clamped(self, master):
        # Non-port subs ignored, port numbers outside 1..16 dropped.
        master.port_ids = tuple(f"port[{n}]" for n in range(0, 200)) + ("mode", "port[x]")
        for n in range(5, 200):
            for key in ("status", "vendorid", "deviceid", "productname", "serial"):
                master.points[f"iolinkmaster/port[{n}]/iolinkdevice/{key}"] = (503, None)
        doc = _scanner().probe()
        requested = {b["adr"] for _, b in master.requests}
        assert "/iolinkmaster/port[17]/iolinkdevice/status/getdata" not in requested
        assert "/iolinkmaster/port[0]/iolinkdevice/status/getdata" not in requested
        assert [p["port"] for p in doc["ports"]] == list(range(1, scanner_mod.MAX_PORTS + 1))

    def test_missing_optional_master_point_tolerated(self, master):
        # A firmware without deviceinfo/revision answers 400; identity
        # reads skip it instead of aborting the scan.
        master.points.pop("deviceinfo/revision")
        doc = _scanner().probe()
        assert "revision" not in doc["master"]
        assert doc["connected"] == 2


class TestErrors:
    def test_gettree_unauthorized_raises(self, master):
        # p.37: 401 when security mode is active and no auth is given.
        master.gettree_code = 401
        with pytest.raises(IOLinkError, match="401"):
            _scanner().probe()

    def test_device_error_code_raises(self, master):
        master.points["iolinkmaster/port[1]/iolinkdevice/vendorid"] = (531, None)
        with pytest.raises(IOLinkError, match="531"):
            _scanner().probe()

    def test_html_server_is_not_iotcore(self, monkeypatch):
        monkeypatch.setattr(
            requests, "post", lambda *a, **k: FakeResponse("<html>login</html>", 200)
        )
        with pytest.raises(IOLinkError, match="not an ifm IoT Core endpoint"):
            _scanner().probe()

    def test_json_without_code_is_not_iotcore(self, monkeypatch):
        monkeypatch.setattr(requests, "post", lambda *a, **k: FakeResponse({"status": "ok"}))
        with pytest.raises(IOLinkError, match="no diagnostic code"):
            _scanner().probe()

    def test_http_404_is_not_iotcore(self, monkeypatch):
        monkeypatch.setattr(requests, "post", lambda *a, **k: FakeResponse("not found", 404))
        with pytest.raises(IOLinkError, match="HTTP 404"):
            _scanner().probe()

    def test_cid_mismatch_refused(self, monkeypatch):
        monkeypatch.setattr(
            requests,
            "post",
            lambda *a, **k: FakeResponse({"cid": 999, "code": 200, "data": {}}),
        )
        with pytest.raises(IOLinkError, match="cid"):
            _scanner().probe()

    def test_response_size_cap(self, monkeypatch):
        big = "x" * (scanner_mod.MAX_RESPONSE_BYTES + 1)
        monkeypatch.setattr(requests, "post", lambda *a, **k: FakeResponse(big))
        with pytest.raises(IOLinkError, match="size cap"):
            _scanner().probe()

    def test_transport_error_propagates(self, monkeypatch):
        def refused(*a, **k):
            raise requests.exceptions.ConnectionError("Connection refused")

        monkeypatch.setattr(requests, "post", refused)
        with pytest.raises(requests.exceptions.ConnectionError):
            _scanner().probe()


class TestScannerMetadata:
    def test_protocol_name_and_port(self):
        s = IOLinkScanner({"rhost": "127.0.0.1"})
        assert s.get_protocol_name() == "iolink"
        assert s.get_default_port() == 80

    def test_configure(self):
        s = IOLinkScanner({"rhost": "127.0.0.1"})
        s.configure("127.0.0.1", 8085, 5)
        assert s.base_url == "http://127.0.0.1:8085"
        assert not hasattr(s, "flavor")
