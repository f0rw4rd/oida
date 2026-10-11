"""
MTConnect Layer-1 scanner.

A read-only HTTP+XML client for MTConnect agents: /probe, /current,
/sample, /assets. Uses ``requests`` (via the fhir extra's pin) and
``xml.etree`` with DTD/entity declarations refused before parsing
(XXE / billion-laughs defense - MTConnect documents never carry a DTD).

The MTConnect agent side is read-only by specification, so this scanner
has no write path at all.

Wire references: MTConnect Standard Part 1 (REST), Parts 2-3 (Device
Information Model / Streams XML). Verified against the MTConnect
Institute reference agent (cppagent) and the in-repo docker mock.
"""

import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional

from oida.utils.base_scanner import BaseScanner
from oida.utils.lazy_import import lazy_import

requests = lazy_import("requests", "mtconnect")

# Agent documents are count-capped pages; cap the body at 4 MiB - well past
# any legitimate page, a hard ceiling against a hostile or broken agent
# streaming an unbounded body.
MAX_RESPONSE_BYTES = 4_194_304
_CHUNK_BYTES = 8192
MAX_OBSERVATIONS = 500
MAX_SAMPLE_COUNT = 500
MAX_ASSETS = 500
DEFAULT_SAMPLE_COUNT = 100

# Observation data-item types whose latest value reveals production state.
_OEE_KEYS = ("AVAILABILITY", "EXECUTION", "CONTROLLER_MODE", "PROGRAM")


def guard_dtd(head: str, source: str) -> None:
    """Reject XML carrying a DTD/entity declaration before parsing.

    MTConnect documents never carry a DTD or entity declarations, so any is
    refused. stdlib ElementTree resolves no external entities; with DTDs
    barred there is no expansion vector at all.
    """
    lowered = head[:4096].lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise ValueError(
            f"MTConnect agent at {source} returned XML with a DTD/entity "
            "declaration; refused (XXE/entity-expansion defense)"
        )


def _strip(tag: str) -> str:
    """Drop the XML namespace from a tag, leaving the local name."""
    return tag.rsplit("}", 1)[-1]


class MTConnectScanner(BaseScanner):
    """Read-only MTConnect agent client."""

    def get_protocol_name(self) -> str:
        return "mtconnect"

    def get_default_port(self) -> int:
        return 5000

    def check_dependencies(self) -> bool:
        try:
            import requests as _r  # noqa: F401
        except ImportError:
            return False
        return True

    def __init__(self, args: Optional[Dict[str, Any]] = None):
        super().__init__(args or {})
        self.protocol_name = "MTConnect"
        self.base_url = ""
        self.timeout = 10

    # ── HTTP plumbing ─────────────────────────────────────────────────────

    def configure(
        self,
        host: str,
        port: int,
        use_tls: bool,
        timeout: float = 10,
        verify: Any = True,
    ) -> None:
        scheme = "https" if use_tls else "http"
        self.base_url = f"{scheme}://{host}:{port}"
        self.timeout = float(timeout)
        # Verification policy from the CLI layer (fhir precedence:
        # --tls-insecure wins, then --tls-ca bundle, else system store).
        # Never a global urllib3.disable_warnings - that would silence the
        # warning for every OTHER scanner in the same process.
        self.verify = verify

    def connect(self) -> Any:
        # HTTP request/response - "connect" is proven by the first fetch,
        # which returns the parsed /probe document.
        return self.probe()

    def disconnect(self, connection: Any) -> None:
        pass

    def discover(self, connection: Any) -> Dict[str, Any]:
        return connection if isinstance(connection, dict) else {}

    def _http_get(self, path: str, query: str = "") -> ET.Element:
        """GET ``{base}/{path}`` streamed, size-capped, DTD-guarded, parsed."""
        import requests as _requests

        url = f"{self.base_url}/{path}"
        if query:
            url = f"{url}?{query}"
        resp = _requests.get(url, timeout=self.timeout, stream=True, verify=self.verify)
        try:
            resp.raise_for_status()
            body = b""
            for chunk in resp.iter_content(_CHUNK_BYTES):
                if not body:
                    guard_dtd(chunk.decode("utf-8", errors="replace"), url)
                body += chunk
                if len(body) > MAX_RESPONSE_BYTES:
                    raise ValueError(
                        f"MTConnect agent at {url} returned more than "
                        f"{MAX_RESPONSE_BYTES} bytes; refused (response size cap)"
                    )
        finally:
            resp.close()
        guard_dtd(body.decode("utf-8", errors="replace"), url)
        try:
            return ET.fromstring(body.decode("utf-8", errors="replace"))
        except ET.ParseError as e:
            raise ValueError(f"MTConnect agent at {url} returned unparseable XML: {e}") from e

    # ── Document walkers ──────────────────────────────────────────────────

    @staticmethod
    def _dataitem(di: ET.Element) -> Dict[str, str]:
        return {
            "id": di.get("id", ""),
            "type": di.get("type", ""),
            "category": di.get("category", ""),
            "name": di.get("name", ""),
            "units": di.get("units", ""),
        }

    def probe(self) -> Dict[str, Any]:
        """The device model: devices -> components -> data items."""
        root = self._http_get("probe")
        devices: List[Dict[str, Any]] = []
        for dev in root.iter():
            if _strip(dev.tag) != "Device":
                continue
            components: List[Dict[str, Any]] = []
            for comp in dev.iter():
                if comp is dev:
                    continue
                # A component is any element with a direct <DataItems>
                # container; only its DIRECT DataItem children belong to it
                # (avoids nested double-count).
                container = next((c for c in comp if _strip(c.tag) == "DataItems"), None)
                if container is None:
                    continue
                items = [self._dataitem(di) for di in container if _strip(di.tag) == "DataItem"]
                if items:
                    components.append(
                        {
                            "component": _strip(comp.tag),
                            "id": comp.get("id", ""),
                            "name": comp.get("name", ""),
                            "data_items": items[:MAX_OBSERVATIONS],
                        }
                    )
            devices.append(
                {
                    "name": dev.get("name", ""),
                    "uuid": dev.get("uuid", ""),
                    "component_count": len(components),
                    "components": components,
                }
            )
        return {"device_count": len(devices), "devices": devices}

    @staticmethod
    def _observations(root: ET.Element) -> List[Dict[str, str]]:
        """Every element carrying a dataItemId, attributed to its DeviceStream."""
        out: List[Dict[str, str]] = []
        for stream in root.iter():
            if _strip(stream.tag) != "DeviceStream":
                continue
            device = stream.get("name", "")
            for el in stream.iter():
                if "dataItemId" not in el.attrib:
                    continue
                out.append(
                    {
                        "data_item_id": el.get("dataItemId", ""),
                        "type": _strip(el.tag),
                        "name": el.get("name", ""),
                        "device": device,
                        "timestamp": el.get("timestamp", ""),
                        "sequence": el.get("sequence", ""),
                        "value": (el.text or "").strip(),
                    }
                )
                if len(out) >= MAX_OBSERVATIONS:
                    return out
        return out

    def current(self) -> Dict[str, Any]:
        """Latest value of every data item (a snapshot of the machine now)."""
        root = self._http_get("current")
        return {"observation_count": 0, "observations": self._observations(root), "root": root}

    def sample(self, count: int = DEFAULT_SAMPLE_COUNT) -> Dict[str, Any]:
        """One bounded /sample page (count clamped to [1, MAX_SAMPLE_COUNT])."""
        count = max(1, min(int(count), MAX_SAMPLE_COUNT))
        root = self._http_get("sample", query=f"count={count}")
        return {"observation_count": 0, "observations": self._observations(root), "root": root}

    def assets(self) -> Dict[str, Any]:
        """Assets the agent knows (cutting tools, fixtures, programs)."""
        root = self._http_get("assets")
        asset_list: List[Dict[str, str]] = []
        for el in root.iter():
            if _strip(el.tag) != "Assets":
                continue
            for asset in list(el)[:MAX_ASSETS]:
                asset_list.append(
                    {
                        "asset_type": _strip(asset.tag),
                        "asset_id": asset.get("assetId", ""),
                        "timestamp": asset.get("timestamp", ""),
                    }
                )
            break
        return {"asset_count": len(asset_list), "assets": asset_list}

    @staticmethod
    def stream_header(root: ET.Element) -> Dict[str, Any]:
        """Sequence bookkeeping from a Streams document <Header>."""
        for el in root.iter():
            if _strip(el.tag) == "Header":
                return {
                    "instance_id": el.get("instanceId", ""),
                    "sender": el.get("sender", ""),
                    "version": el.get("version", ""),
                    "next_sequence": el.get("nextSequence", ""),
                    "first_sequence": el.get("firstSequence", ""),
                    "last_sequence": el.get("lastSequence", ""),
                }
        return {}

    def production_summary(self, observations: List[Dict[str, str]]) -> Dict[str, str]:
        """AVAILABILITY/EXECUTION/mode/program picks across devices."""
        picks: Dict[str, Dict[str, str]] = {}
        for o in observations:
            key = (o.get("type") or "").upper()
            if key in _OEE_KEYS and key not in picks:
                picks[key] = o
        return {k.lower(): v.get("value", "") for k, v in picks.items()}

    def run_scan(self) -> Dict[str, Any]:
        # Layer-2 runner orchestrates; this exists for BaseScanner parity.
        return {}
