#!/usr/bin/env python3
"""
Mock IO-Link masters for OIDA testing (both field dialects).

One script, dialect selected by IO_DIALECT env (default iotcore):

- iotcore (ifm IoT Core style): every read is POST / with
  {"code": "request", "cid": N, "adr": "/iolinkmaster/..."} and answers
  {"cid": N, "code": 200, "data": {"value": ...}}.
- rest (Balluff/Turck style): plain GET of the same /iolinkmaster/...
  paths, answers {"value": ...} (or raw scalar for /count).

Simulated master: 4 ports; port 1 and 3 carry devices (a distance
sensor and a pressure sensor), ports 2/4 empty. No auth - the finding
the scanner reports.
"""

import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

IO_DIALECT = os.environ.get("IO_DIALECT", "iotcore")
# Container default 8080 (compose maps host 8085/8086 -> 8080); a bare
# `python3 iolink_master.py` locally still gets a sane port.
HOST_PORT = ("0.0.0.0", int(os.environ.get("IO_PORT", "8080")))

# 4-port master: port 1 distance sensor, port 3 pressure sensor.
PORT_STATUS = {1: 5, 2: 0, 3: 5, 4: 0}  # 5 = communication up
DEVICES = {
    1: {
        "vendorid": 260,
        "vendorname": "ifm electronic",
        "productid": 1246,
        "productname": "VVB001 distance sensor",
        "serialnumber": "2024-AB-0117",
        "devicealias": "dist01",
    },
    3: {
        "vendorid": 278,
        "vendorname": "Balluff",
        "productid": 4711,
        "productname": "BNI0057 pressure sensor",
        "serialnumber": "B-773411",
        "devicealias": "press01",
    },
}


def _pdin(port: int) -> int:
    # Plausible live-ish process values, gently drifting.
    if port == 1:
        return 1234 + int(20 * (1 + __import__("math").sin(time.time() / 7)))
    if port == 3:
        return 4200 + int(40 * (1 + __import__("math").cos(time.time() / 5)))
    return 0


# /iolinkmaster/port[n]/... -> value resolver (both dialects share it)
def resolve(adr: str):
    if adr == "/iolinkmaster/port/count":
        return len(PORT_STATUS)
    if adr.startswith("/iolinkmaster/port["):
        try:
            n = int(adr.split("[", 1)[1].split("]", 1)[0])
        except (IndexError, ValueError):
            return None
        rest = adr.split("]", 1)[1]
        if rest == "/status":
            return PORT_STATUS.get(n)
        if rest.startswith("/iolinkdevice/"):
            key = rest[len("/iolinkdevice/") :]
            if key.endswith("/getdata"):
                key = key[: -len("/getdata")]
            if key == "pdin":
                return _pdin(n) if PORT_STATUS.get(n) else None
            dev = DEVICES.get(n)
            if dev is None:
                return None
            return dev.get(key)
        return None
    # Unknown path areas (masterdata, config...) -> not found
    return None


class IoTCoreHandler(BaseHTTPRequestHandler):
    """POST / carrying {"code":"request","cid":N,"adr":...}."""

    protocol_version = "HTTP/1.1"

    def do_POST(self):
        if self.path.rstrip("/") != "":
            self._send(404, b"not found\n", "text/plain")
            return
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._send(400, b"bad json\n", "text/plain")
            return
        adr = body.get("adr", "")
        value = resolve(adr)
        if value is None:
            envelope = {"cid": body.get("cid", 0), "code": 404, "data": {}}
        else:
            envelope = {
                "cid": body.get("cid", 0),
                "code": 200,
                "data": {"value": value},
            }
        self._send(200, json.dumps(envelope).encode(), "application/json")

    def do_GET(self):
        # IoT Core servers 404/405 plain GETs; autodetect keys off this.
        self._send(405, b"method not allowed\n", "text/plain")

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        print(f"[iolink-iotcore] {self.address_string()} {fmt % args}")


class RestHandler(BaseHTTPRequestHandler):
    """Plain GET of /iolinkmaster/... paths (Balluff/Turck style)."""

    protocol_version = "HTTP/1.1"

    def do_GET(self):
        # HTTP clients percent-encode the brackets (requests -> port%5B1%5D);
        # real masters accept both spellings, so decode before resolving.
        value = resolve(unquote(self.path))
        if value is None:
            self._send(404, b"not found\n", "text/plain")
            return
        # /count answers a bare scalar; deeper paths answer {"value": ...}.
        if isinstance(value, int) and self.path.endswith("/count"):
            body = json.dumps(value).encode()
        else:
            body = json.dumps({"value": value}).encode()
        self._send(200, body, "application/json")

    def do_POST(self):
        self._send(405, b"method not allowed\n", "text/plain")

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        print(f"[iolink-rest] {self.address_string()} {fmt % args}")


if __name__ == "__main__":
    handler = IoTCoreHandler if IO_DIALECT == "iotcore" else RestHandler
    print(f"[iolink] dialect={IO_DIALECT} listening on {HOST_PORT[0]}:{HOST_PORT[1]}")
    ThreadingHTTPServer(HOST_PORT, handler).serve_forever()
