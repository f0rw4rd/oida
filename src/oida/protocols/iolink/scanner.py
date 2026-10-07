"""
IO-Link Layer-1 scanner.

Read-only client for an IO-Link master's HTTP/JSON interface (the
"webservices" surface every modern master exposes for engineering and
IIoT integration). Two dialects exist in the field:

- ``iotcore`` (ifm IoT Core style): one endpoint; every read is a POST
  carrying ``{"code": "request", "cid": N, "adr": "/iolinkmaster/..."}`
  and answers ``{"cid": N, "code": 200, "data": {...}}``.
- ``rest`` (Balluff/Turck style): plain GET of the same
  ``/iolinkmaster/...`` paths.

The walk enumerates ports, then per connected port reads the device
identity (vendor/product) and one process-data (pdin) sample. No write
path exists in this scanner.

Wire reference: IO-Link Interface and System Specification, part 3
(Webservices / JSON interfaces), and verified against the in-repo mocks
(iotcore on :8085, rest on :8086).
"""

import json
from typing import Any, Dict, List, Optional

from oida.utils.base_scanner import BaseScanner
from oida.utils.lazy_import import lazy_import

requests = lazy_import("requests", "iolink")

# JSON responses are small (port status, one pdin sample); anything past
# 256 KiB is a broken or hostile master, not a document.
MAX_RESPONSE_BYTES = 262_144

# Port enumeration bounds: masters ship 1..16 ports; the count query is
# trusted but clamped so a hostile "count": 10**9 cannot drive the walk.
MAX_PORTS = 16

# Well-known IoT Core application error codes (subset that matter here).
_IOTCORE_NOT_FOUND = 404

_DEVICE_KEYS = (
    "vendorid",
    "productid",
    "serialnumber",
    "productname",
    "devicealias",
)


class IOLinkScanner(BaseScanner):
    """Read-only IO-Link master JSON-interface client."""

    def get_protocol_name(self) -> str:
        return "iolink"

    def get_default_port(self) -> int:
        # ifm IoT Core default; Balluff/Turck run 1088 - always overridable.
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
        # "auto" resolves on first successful read; pinned by --flavor.
        self.flavor = "auto"

    # ── HTTP plumbing ─────────────────────────────────────────────────────

    def configure(self, host: str, port: int, timeout: int, flavor: str = "auto") -> None:
        self.base_url = f"http://{host}:{port}"
        self.timeout = timeout
        self.flavor = flavor

    def _read(self, adr: str, cid: int = 1) -> Optional[Any]:
        """One logical read through the active (or both, for auto) dialect.

        Returns the ``value`` payload on success, None on a clean
        application-level miss (unknown path / no device). Transport and
        parse errors raise - the caller classifies them.
        """
        if self.flavor in ("auto", "iotcore"):
            try:
                value = self._post_iotcore(adr, cid)
            except _DialectMismatch:
                if self.flavor == "iotcore":
                    raise
                value = None
            except _requests_errors():
                # A server that is not an IoT Core endpoint answers POST /
                # with a 200 HTML page (SPA catch-all), a redirect, or a 5xx
                # - none of which say "wrong dialect" by status alone, but
                # all of which fail JSON envelope parsing. In auto mode that
                # is a dialect miss, not a dead master: fall through to the
                # REST dialect before giving up. A pinned iotcore flavor
                # keeps the error (the operator chose it).
                if self.flavor == "iotcore":
                    raise
                value = None
            else:
                if self.flavor == "auto" and adr != _PROBE_PATH:
                    # First iotcore answer wins: pin auto for the session.
                    self.flavor = "iotcore"
                return value
        return self._get_rest(adr)

    def _post_iotcore(self, adr: str, cid: int) -> Any:
        import requests as _requests

        resp = _requests.post(
            self.base_url + "/",
            json={"code": "request", "cid": cid, "adr": adr},
            timeout=self.timeout,
        )
        if resp.status_code == 405 or resp.status_code == 404:
            # Endpoint shape says "not an IoT Core server here".
            raise _DialectMismatch(f"POST / -> HTTP {resp.status_code}")
        resp.raise_for_status()
        self._cap(resp)
        envelope = json.loads(resp.text)
        code = envelope.get("code")
        if code == _IOTCORE_NOT_FOUND:
            return None
        if code != 200:
            raise ValueError(
                f"IO-Link master at {self.base_url} returned iotcore code {code} for {adr}"
            )
        return envelope.get("data", {}).get("value")

    def _get_rest(self, adr: str) -> Any:
        import requests as _requests

        resp = _requests.get(self.base_url + adr, timeout=self.timeout)
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        self._cap(resp)
        doc = json.loads(resp.text)
        if isinstance(doc, dict):
            return doc.get("value", doc)
        return doc

    @staticmethod
    def _cap(resp: Any) -> None:
        if len(resp.content) > MAX_RESPONSE_BYTES:
            raise ValueError(
                f"IO-Link master at {resp.url} returned more than "
                f"{MAX_RESPONSE_BYTES} bytes; refused (response size cap)"
            )

    # ── Enumeration walk ──────────────────────────────────────────────────

    def probe(self) -> Dict[str, Any]:
        """Port inventory + per-port device identity + one pdin sample."""
        raw_count = self._read(_PROBE_PATH)
        if raw_count is None:
            raise ValueError(
                f"IO-Link master at {self.base_url} returned no port count for {_PROBE_PATH}"
            )
        try:
            # Clamp both ends: a hostile count of 0, -3, or 10**9 must not
            # produce an empty walk, a negative export field, or an OverflowError.
            port_count = min(max(int(raw_count), 0), MAX_PORTS)
        except (TypeError, ValueError, OverflowError):
            raise ValueError(
                f"IO-Link master at {self.base_url} returned a non-numeric port count: {raw_count!r}"
            ) from None
        ports: List[Dict[str, Any]] = []
        for n in range(1, port_count + 1):
            ports.append(self._port(n))
        return {
            # "auto" only resolves once an iotcore envelope answered; a master
            # with zero ports makes no further reads, so report it honestly.
            "flavor": self.flavor if self.flavor != "auto" else "rest",
            "port_count": port_count,
            "ports": ports,
            "connected": sum(1 for p in ports if p["connected"]),
        }

    def _port(self, n: int) -> Dict[str, Any]:
        base = f"/iolinkmaster/port[{n}]"
        status = self._read(f"{base}/status")
        connected = _is_connected(status)
        info: Dict[str, Any] = {
            "port": n,
            "connected": connected,
            "status": status,
        }
        if not info["connected"]:
            return info
        device: Dict[str, Any] = {}
        for key in _DEVICE_KEYS:
            value = self._read(f"{base}/iolinkdevice/{key}/getdata")
            if value is not None:
                device[key] = value
        pdin = self._read(f"{base}/iolinkdevice/pdin/getdata")
        if pdin is not None:
            device["pdin"] = pdin
        info["device"] = device
        return info

    # BaseScanner surface: HTTP fetch/response cycle - connect IS the first
    # read, discovery is the port walk.
    def connect(self) -> Any:
        return self.probe()

    def disconnect(self, connection: Any) -> None:
        pass

    def discover(self, connection: Any) -> Dict[str, Any]:
        return connection if isinstance(connection, dict) else {}


# The autodetect sentinel read: every master answers the port count.
_PROBE_PATH = "/iolinkmaster/port/count"


class _DialectMismatch(Exception):
    """The peer answered in a way only the OTHER dialect would."""


def _is_connected(status: Any) -> bool:
    """Port attached <=> status nonzero. Some dialects answer JSON strings
    ("0"/"5"); a bare truthiness check reads the string "0" as connected."""
    if isinstance(status, str):
        try:
            return bool(int(status.strip(), 0))
        except ValueError:
            return bool(status.strip())
    return bool(status)


def _requests_errors() -> tuple:
    """(JSONDecodeError-subset, HTTPError) tuple for except-clauses.

    json.JSONDecodeError subclasses ValueError, so catching ValueError
    covers non-JSON bodies; requests' raise_for_status HTTPError covers
    5xx/redirect-to-error answers. Imported lazily: requests is optional.
    """
    import requests as _requests

    return (ValueError, _requests.exceptions.HTTPError)
