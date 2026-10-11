#!/usr/bin/env python3
"""
Mock ifm IoT Core IO-Link master for OIDA testing.

Follows the IoT Core API as documented in the ifm AL1331 operating
instructions 80284124/03 (10/2021), chapter 9.2:

- POST / with {"code": "request", "cid": N, "adr": "data_point/service"}
  (p.36) and GET /data_point/service (p.35); both return
  {"cid": N, "data": {...}, "code": diag_code}. GET answers carry cid -1.
- Every address needs a service: getdata on data points, gettree /
  getidentity on the root (p.38, p.121-126). A bare data point is a bad
  request (400).
- Diagnostic codes from p.37 only: 200 OK, 400 bad request, 503 service
  unavailable (no IO-Link device at the port). There is no 404.
- Tree: deviceinfo/* (p.55), devicetag/applicationtag (p.57),
  iolinkmaster/port[n]/iolinkdevice/{status,vendorid,deviceid,
  productname,serial,pdin} (p.49, p.54, profile iolinkdevice_full p.113).

Simulated master: 4 ports; port 1 and 3 carry devices, ports 2/4 empty.
iolinkdevice/status uses the ifm convention 0 = no device, 2 = operate
(the AL1331 manual lists the data point but not its values). No auth:
the finding the scanner reports.
"""

import json
import math
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

# Container default 8080 (compose maps host 8085 -> 8080); a bare
# `python3 iolink_master.py` locally still gets a sane port.
HOST_PORT = ("0.0.0.0", int(os.environ.get("IO_PORT", "8080")))

OK = 200
BAD_REQUEST = 400
UNAVAILABLE = 503

PORT_COUNT = 4
DEVICEINFO = {
    "productcode": "AL1350",
    "vendor": "ifm electronic gmbh",
    "devicefamily": "IO-Link master DataLine",
    "hwrevision": "AB",
    "serialnumber": "000201234567",
    "revision": "2.3.29",
    "bootloaderrevision": "1.1.2",
    "fieldbustype": "IoT",
}
DEVICETAG = {"applicationtag": "line3-cell2-master"}

DEVICES = {
    1: {
        "vendorid": 310,
        "deviceid": 1342,
        "productname": "VVB001",
        "serial": "000008512993",
    },
    3: {
        "vendorid": 310,
        "deviceid": 1046,
        "productname": "TN2531",
        "serial": "000174210147",
    },
}

DEVICE_POINTS = ("status", "vendorid", "deviceid", "productname", "serial", "pdin")


def _pdin(port: int) -> str:
    # Process input data is a hex string (manual p.49: "03C9").
    if port == 1:
        return f"{1234 + int(20 * (1 + math.sin(time.time() / 7))):04X}"
    return f"{0x03C9 + int(4 * (1 + math.cos(time.time() / 5))):04X}"


def _data_node(name: str) -> dict:
    return {
        "identifier": name,
        "type": "data",
        "format": {"type": "string", "namespace": "json", "encoding": "UTF-8"},
    }


def _tree() -> dict:
    """Device description (gettree output shape, manual p.39/p.126)."""
    ports = []
    for n in range(1, PORT_COUNT + 1):
        ports.append(
            {
                "identifier": f"port[{n}]",
                "type": "structure",
                "profiles": ["iolinkmaster"],
                "subs": [
                    _data_node("mode"),
                    {
                        "identifier": "iolinkdevice",
                        "type": "structure",
                        "profiles": ["iolinkdevice_full"],
                        "subs": [_data_node(k) for k in DEVICE_POINTS],
                    },
                ],
            }
        )
    return {
        "identifier": "device",
        "type": "device",
        "subs": [
            {
                "identifier": "deviceinfo",
                "type": "structure",
                "profiles": ["deviceinfo"],
                "subs": [_data_node(k) for k in DEVICEINFO],
            },
            {
                "identifier": "devicetag",
                "type": "structure",
                "profiles": ["devicetag"],
                "subs": [_data_node(k) for k in DEVICETAG],
            },
            {
                "identifier": "iolinkmaster",
                "type": "structure",
                "subs": ports,
            },
        ],
    }


def _prune(node: dict, level) -> dict:
    out = {k: v for k, v in node.items() if k != "subs"}
    subs = node.get("subs")
    if subs is None:
        return out
    if level is None:
        out["subs"] = [_prune(s, None) for s in subs]
    elif level <= 0:
        out["subs"] = []
    else:
        out["subs"] = [_prune(s, level - 1) for s in subs]
    return out


def gettree(data):
    data = data if isinstance(data, dict) else {}
    node = _tree()
    sub_adr = str(data.get("adr", "")).strip("/")
    if sub_adr:
        for part in sub_adr.split("/"):
            node = next((s for s in node.get("subs", []) if s.get("identifier") == part), None)
            if node is None:
                return BAD_REQUEST, None
    level = data.get("level")
    try:
        level = None if level is None else int(level)
    except (TypeError, ValueError):
        return BAD_REQUEST, None
    return OK, _prune(node, level)


def getdata(point: str):
    """data point path (no leading slash, no service) -> (code, value)."""
    parts = point.split("/")
    if len(parts) == 2 and parts[0] == "deviceinfo" and parts[1] in DEVICEINFO:
        return OK, DEVICEINFO[parts[1]]
    if len(parts) == 2 and parts[0] == "devicetag" and parts[1] in DEVICETAG:
        return OK, DEVICETAG[parts[1]]
    if (
        len(parts) == 4
        and parts[0] == "iolinkmaster"
        and parts[1].startswith("port[")
        and parts[1].endswith("]")
        and parts[2] == "iolinkdevice"
        and parts[3] in DEVICE_POINTS
    ):
        try:
            n = int(parts[1][5:-1])
        except ValueError:
            return BAD_REQUEST, None
        if not 1 <= n <= PORT_COUNT:
            return BAD_REQUEST, None
        dev = DEVICES.get(n)
        if parts[3] == "status":
            return OK, 2 if dev else 0
        if dev is None:
            # Manual p.37: 503 = no IO-Link device at IO-Link port.
            return UNAVAILABLE, None
        if parts[3] == "pdin":
            return OK, _pdin(n)
        return OK, dev[parts[3]]
    return BAD_REQUEST, None


def dispatch(adr: str, data):
    """IoT Core address (data_point/service) -> (code, data field or None)."""
    adr = adr.strip("/")
    if adr == "gettree" or adr.endswith("/gettree"):
        if adr != "gettree":
            data = dict(data or {}, adr=adr[: -len("/gettree")])
        return gettree(data)
    if adr == "getidentity":
        return OK, {
            "iot": {"name": "IoT Core mock", "version": "1.0.0"},
            "device": {
                "serialnumber": DEVICEINFO["serialnumber"],
                "hwrevision": DEVICEINFO["hwrevision"],
                "swrevision": DEVICEINFO["revision"],
            },
            "security": {"securitymode": "inactive", "activeconnection": "tcp_if"},
        }
    if adr.endswith("/getdata"):
        code, value = getdata(adr[: -len("/getdata")])
        return code, ({"value": value} if code == OK else None)
    # Bare data point or unknown service: not a request IoT Core accepts.
    return BAD_REQUEST, None


def envelope(cid, code, data) -> bytes:
    body = {"cid": cid}
    if data is not None:
        body["data"] = data
    body["code"] = code
    return json.dumps(body).encode()


class IoTCoreHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        if self.path.rstrip("/") != "":
            self._send(404, b"not found\n", "text/plain")
            return
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            body = None
        if not isinstance(body, dict) or body.get("code") != "request":
            cid = body.get("cid", -1) if isinstance(body, dict) else -1
            self._send(200, envelope(cid, BAD_REQUEST, None), "application/json")
            return
        code, data = dispatch(str(body.get("adr", "")), body.get("data"))
        self._send(200, envelope(body.get("cid", -1), code, data), "application/json")

    def do_GET(self):
        # Manual p.35: http://ip/datapoint/service; read-only services only.
        # HTTP clients percent-encode the brackets (port%5B1%5D).
        adr = unquote(self.path.split("?", 1)[0])
        if adr.strip("/").endswith("setdata"):
            code, data = BAD_REQUEST, None
        else:
            code, data = dispatch(adr, None)
        self._send(200, envelope(-1, code, data), "application/json")

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        print(f"[iolink-iotcore] {self.address_string()} {fmt % args}")


if __name__ == "__main__":
    print(f"[iolink] ifm IoT Core mock listening on {HOST_PORT[0]}:{HOST_PORT[1]}")
    ThreadingHTTPServer(HOST_PORT, IoTCoreHandler).serve_forever()
