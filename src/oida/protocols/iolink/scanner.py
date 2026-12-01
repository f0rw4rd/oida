"""
IO-Link Layer-1 scanner (ifm IoT Core, experimental).

Read-only client for the ifm IoT Core HTTP/JSON interface of an IO-Link
master. Reference: ifm AL1331 operating instructions 80284124/03
(10/2021), chapter 9.2 "ifm IoT Core" and the IoT Core appendix:

- p.36: POST request ``{"code": "request", "cid": N, "adr":
  "data_point/service"}``; return ``{"cid": N, "data": {...}, "code":
  diag_code}``. Every address carries a service suffix (``/getdata``);
  a bare data point is not a request.
- p.37: diagnostic codes 200 OK, 230-233 OK variants, 400, 401, 403,
  500, 503 "Service Unavailable (e.g. IO-Link port in wrong operating
  mode; no IO-Link device at IO-Link port)", 530-532. There is no 404.
- p.38/39, p.126: ``gettree`` (optionally ``data: {"adr", "level"}``)
  returns the device description; the master's ports are the
  ``port[n]`` subs of ``iolinkmaster``. No port-count data point exists.
- p.54 (9.2.14): ``iolinkmaster/port[n]/iolinkdevice/{status, vendorid,
  deviceid, productname, serial}``; p.49 (9.2.11): ``.../pdin``.
- p.55 (9.2.17): master identity under ``deviceinfo/``; p.57 (9.2.20):
  ``devicetag/applicationtag``.

Not yet checked against a real master; the CLI marks it experimental.
No write path exists in this scanner.
"""

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from oida.utils.base_scanner import BaseScanner
from oida.utils.lazy_import import lazy_import

requests = lazy_import("requests", "iolink")

# The device tree and single data points are small; anything past 256 KiB
# is a broken or hostile master, not a document.
MAX_RESPONSE_BYTES = 262_144

# Port enumeration bound: masters ship 1..16 ports. gettree output is
# trusted only up to this many port[n] entries.
MAX_PORTS = 16

# IoT Core diagnostic codes (AL1331 manual p.37).
IOTCORE_OK_CODES = frozenset({200, 230, 231, 232, 233})
IOTCORE_UNAVAILABLE = 503  # no IO-Link device at the port / wrong port mode
IOTCORE_CODE_TEXT = {
    400: "Bad request",
    401: "Unauthorized; security mode active?",
    403: "Forbidden",
    500: "Internal Server Error",
    503: "Service Unavailable",
    530: "The requested data is invalid",
    531: "IO-Link error",
    532: "PLC connected Error",
}

# Master identity (deviceinfo, p.55) and application tag (devicetag, p.57).
MASTER_DATAPOINTS = (
    "deviceinfo/vendor",
    "deviceinfo/productcode",
    "deviceinfo/serialnumber",
    "deviceinfo/hwrevision",
    "deviceinfo/revision",
    "devicetag/applicationtag",
)

# Device identity under iolinkmaster/port[n]/iolinkdevice (p.54).
DEVICE_KEYS = ("vendorid", "deviceid", "productname", "serial")

_PORT_ID = re.compile(r"^port\[(\d+)\]$")


class IOLinkError(ValueError):
    """The peer is not an IoT Core endpoint or answered with an error code."""


class IOLinkScanner(BaseScanner):
    """Read-only ifm IoT Core client for IO-Link masters."""

    def get_protocol_name(self) -> str:
        return "iolink"

    def get_default_port(self) -> int:
        # IoT Core plain-HTTP interface (AL1331 manual p.123, tcp_if: port 80).
        return 80

    def check_dependencies(self) -> bool:
        try:
            import requests as _r  # noqa: F401
        except ImportError:
            return False
        return True

    def __init__(self, args: Optional[Dict[str, Any]] = None):
        super().__init__(args or {"rhost": "127.0.0.1"})
        self.protocol_name = "IO-Link"
        self.base_url = ""
        self.timeout = 10
        self._cid = 0

    # ── HTTP plumbing ─────────────────────────────────────────────────────

    def configure(self, host: str, port: int, timeout: int) -> None:
        # IPv6 literals need brackets in a URL authority.
        url_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
        self.base_url = f"http://{url_host}:{port}"
        self.timeout = timeout

    def request(self, adr: str, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """One IoT Core POST request; returns the parsed return envelope.

        Raises IOLinkError when the answer is not an IoT Core envelope.
        Transport errors (requests.exceptions.ConnectionError, Timeout)
        propagate unchanged for the runner to classify.
        """
        import requests as _requests

        self._cid += 1
        body: Dict[str, Any] = {"code": "request", "cid": self._cid, "adr": adr}
        if data is not None:
            body["data"] = data
        resp = _requests.post(self.base_url + "/", json=body, timeout=self.timeout, stream=True)
        # Stream with a hard cap: resp.content would buffer an unbounded
        # body from a hostile master before any size check could run.
        try:
            raw = b""
            for chunk in resp.iter_content(8192):
                raw += chunk
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise IOLinkError(
                        f"IO-Link master at {self.base_url} returned more than "
                        f"{MAX_RESPONSE_BYTES} bytes; refused (response size cap)"
                    )
        finally:
            resp.close()
        try:
            envelope = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError:
            raise IOLinkError(
                f"{self.base_url} is not an ifm IoT Core endpoint "
                f"(HTTP {resp.status_code}, non-JSON answer to {adr})"
            ) from None
        code = envelope.get("code") if isinstance(envelope, dict) else None
        if not isinstance(code, int) or isinstance(code, bool):
            raise IOLinkError(
                f"{self.base_url} is not an ifm IoT Core endpoint "
                f"(HTTP {resp.status_code}, no diagnostic code in answer to {adr})"
            )
        cid = envelope.get("cid")
        if cid is not None and cid != self._cid:
            raise IOLinkError(
                f"IO-Link master at {self.base_url} answered cid {cid!r} "
                f"to request cid {self._cid} ({adr})"
            )
        return envelope

    def _getdata(self, datapoint: str) -> Tuple[int, Any]:
        """``<datapoint>/getdata`` -> (diagnostic code, value or None)."""
        adr = f"/{datapoint.strip('/')}/getdata"
        envelope = self.request(adr)
        code = envelope["code"]
        if code not in IOTCORE_OK_CODES:
            return code, None
        data = envelope.get("data")
        if not isinstance(data, dict) or "value" not in data:
            raise IOLinkError(
                f"IO-Link master at {self.base_url} returned no value for {adr} (code {code})"
            )
        return code, data["value"]

    def getdata(self, datapoint: str) -> Optional[Any]:
        """The data point's value; None on 503 (unavailable); other codes raise."""
        code, value = self._getdata(datapoint)
        if code in IOTCORE_OK_CODES:
            return value
        if code == IOTCORE_UNAVAILABLE:
            return None
        raise IOLinkError(
            f"IO-Link master at {self.base_url} returned IoT Core code "
            f"{_code_text(code)} for /{datapoint.strip('/')}/getdata"
        )

    def gettree(self, adr: str, level: int) -> Dict[str, Any]:
        """``gettree`` for one subtree (manual p.39, p.126)."""
        envelope = self.request("/gettree", {"adr": adr, "level": level})
        code = envelope["code"]
        if code not in IOTCORE_OK_CODES:
            raise IOLinkError(
                f"IO-Link master at {self.base_url} returned IoT Core code "
                f"{_code_text(code)} for gettree {adr}"
            )
        tree = envelope.get("data")
        if not isinstance(tree, dict) or not isinstance(tree.get("subs"), list):
            raise IOLinkError(
                f"IO-Link master at {self.base_url} returned no subtree for gettree {adr}"
            )
        return tree

    # ── Enumeration walk ──────────────────────────────────────────────────

    def list_ports(self) -> List[int]:
        """Port numbers from the ``iolinkmaster`` subtree (port[n] subs)."""
        tree = self.gettree("iolinkmaster", 1)
        ports = set()
        for sub in tree["subs"]:
            if not isinstance(sub, dict):
                continue
            m = _PORT_ID.match(str(sub.get("identifier", "")))
            if m:
                n = int(m.group(1))
                if 1 <= n <= MAX_PORTS:
                    ports.add(n)
        return sorted(ports)

    def master_info(self) -> Dict[str, Any]:
        """Master identity; data points this firmware lacks are left out."""
        info: Dict[str, Any] = {}
        for dp in MASTER_DATAPOINTS:
            code, value = self._getdata(dp)
            if code in IOTCORE_OK_CODES and value is not None:
                info[dp.split("/", 1)[1]] = value
        return info

    def probe(self) -> Dict[str, Any]:
        """Port inventory + master identity + per-port device identity."""
        port_numbers = self.list_ports()
        master = self.master_info()
        ports = [self._port(n) for n in port_numbers]
        return {
            "dialect": "iotcore",
            "master": master,
            "port_count": len(ports),
            "ports": ports,
            "connected": sum(1 for p in ports if p["connected"]),
        }

    def _port(self, n: int) -> Dict[str, Any]:
        base = f"iolinkmaster/port[{n}]/iolinkdevice"
        status = self.getdata(f"{base}/status")
        device: Dict[str, Any] = {}
        for key in DEVICE_KEYS:
            value = self.getdata(f"{base}/{key}")
            if value is not None:
                device[key] = value
        # 503 on the identity data points = no IO-Link device at the port
        # (manual p.37); the status value itself is reported raw.
        info: Dict[str, Any] = {"port": n, "connected": bool(device), "status": status}
        if not device:
            return info
        pdin = self.getdata(f"{base}/pdin")
        if pdin is not None:
            device["pdin"] = pdin
        info["device"] = device
        return info

    # BaseScanner surface: HTTP request/response cycle - connect IS the
    # first read, discovery is the port walk.
    def connect(self) -> Any:
        return self.probe()

    def disconnect(self, connection: Any) -> None:
        pass

    def discover(self, connection: Any) -> Dict[str, Any]:
        return connection if isinstance(connection, dict) else {}


def _code_text(code: int) -> str:
    text = IOTCORE_CODE_TEXT.get(code)
    return f"{code} ({text})" if text else str(code)
