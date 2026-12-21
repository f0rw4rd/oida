"""
MTConnect NXC-style Connection Class

Provides the NXC-style callable ``mtconnect`` class that auto-executes
on instantiation. Pure-read scanner: the MTConnect agent side is
read-only by specification, so there are no write paths and no fuzz
group beyond the shared --confirm plumbing.
"""

from typing import Any, Optional

from oida.connection import NetworkConnection
from oida.protocols.mtconnect.scanner import MTConnectAgentError, MTConnectScanner


class mtconnect(NetworkConnection):
    """MTConnect agent scanner (NXC-style, read-only)."""

    # True only after a real agent document was fetched and parsed - a bare
    # TCP connect to any HTTP server must not report MTConnect success.
    _mtc_document_seen: bool = False

    def __init__(self, args: Any, db: Optional[Any], host: str):
        self.protocol_name = "MTConnect"
        self.default_port = 5000
        self.scanner: Optional[MTConnectScanner] = None
        self._mtc_document_seen: bool = False
        super().__init__(args, db, host)

    def proto_flow(self):
        args = self.args
        port = int(getattr(args, "port", None) or self.default_port)
        use_tls = bool(getattr(args, "tls", False))
        timeout = float(getattr(args, "timeout", 10) or 10)
        # fhir precedence: --tls-insecure wins, then --tls-ca bundle, else
        # the system trust store (verification ON by default).
        if getattr(args, "tls_insecure", False):
            verify: Any = False
        else:
            tls_ca = getattr(args, "tls_ca", None)
            if tls_ca:
                import os

                if not os.path.isfile(tls_ca):
                    self.results["success"] = False
                    self.results["error"] = f"--tls-ca: no such file: {tls_ca}"
                    self.logger.fail(self.results["error"])
                    return
                verify = tls_ca
            else:
                verify = True

        self.logger.info(f"Connecting to {self.host}:{port} ({'HTTPS' if use_tls else 'HTTP'})")

        self.scanner = MTConnectScanner(self._convert_args_to_dict())
        # TLS: URL host must be the operator's name so certificate
        # verification and SNI use it, not the resolved IP.
        url_host = self.host if use_tls else self.ip
        self.scanner.configure(url_host, port, use_tls, timeout=timeout, verify=verify)

        # Baseline: /probe is the discovery document (also proves the agent).
        if not self.enum_host_info():
            return

        self.print_host_info()

        want_current = getattr(args, "current", False)
        want_sample = getattr(args, "sample", False)
        want_assets = getattr(args, "assets", False)

        if want_current:
            self._fetch_current()

        if want_sample:
            self._fetch_sample(int(getattr(args, "count", 100) or 100))

        if want_assets:
            self._fetch_assets()

        self._analyze_security()

        self._document_gate()

    # ── stages ─────────────────────────────────────────────────────────────

    def create_conn_obj(self) -> bool:
        """Fetch /probe - the first document proves the agent is real."""
        import requests as _requests

        from oida.utils.protocol_helpers import classify_connection_failure

        if self.scanner is None:
            raise RuntimeError("scanner is not set")
        try:
            doc = self.scanner.probe()
        except _requests.exceptions.ConnectionError as e:
            # Transport-level (refused/timeout/unreachable): requests wraps
            # the raw errno, and classify_connection_failure reads it.
            self.record_connect_failure(classify_connection_failure(e), exc=e)
            return False
        except _requests.exceptions.Timeout as e:
            # Accepted the connection, then stalled past --timeout: a dead
            # or overloaded agent, not a wrong-protocol peer.
            self.record_connect_failure("timeout", exc=e, detail="read timed out")
            return False
        except MTConnectAgentError as e:
            # An MTConnect agent that refused /probe (MTConnectError, e.g.
            # NO_DEVICE / UNAUTHORIZED): report its errorCodes, but there is
            # no device model to scan, so the run fails.
            self.results["data"]["agent_error"] = {"errors": e.errors}
            self.results["success"] = False
            self.results["error"] = str(e)
            self.logger.fail(str(e))
            return False
        except Exception as e:
            # Live server, wrong protocol: 404, oversized body, DTD guard,
            # unparseable XML, or a document that is not MTConnectDevices
            # (a web page). Not a connect failure - stamp and stop.
            self.results["success"] = False
            self.results["error"] = str(e)
            self.logger.fail(str(e))
            return False
        self._mtc_document_seen = True
        self.results["data"]["probe"] = doc
        self.logger.success(f"Connected to MTConnect agent at {self.host}:{self._eff_port()}")
        return True

    def _eff_port(self) -> int:
        return int(getattr(self.args, "port", None) or self.default_port)

    def enum_host_info(self) -> bool:
        if not self.create_conn_obj():
            return False
        probe_doc = self.results["data"].get("probe", {})
        devices = probe_doc.get("devices", [])
        if devices:
            dev = devices[0]
            self.results["data"]["device_info"] = {
                "device_name": dev.get("name", ""),
                "uuid": dev.get("uuid", ""),
                "component_count": dev.get("component_count", 0),
            }
        return True

    def print_host_info(self):
        info = self.results["data"].get("device_info")
        if not info:
            return
        self.logger.display(f"  Device:        {info.get('device_name', '')}")
        self.logger.display(f"  UUID:          {info.get('uuid', '')}")
        probe_doc = self.results["data"].get("probe", {})
        for dev in probe_doc.get("devices", []):
            if dev.get("data_items"):
                self.logger.display(
                    f"  Device items:  {dev.get('name', '?')} ({len(dev['data_items'])} data items)"
                )
            for comp in dev.get("components", []):
                self.logger.display(
                    f"  Component:     {comp.get('component', '?')} "
                    f"({len(comp.get('data_items', []))} data items)"
                )
        self.logger.display(f"  Components:    {info.get('component_count', 0)}")

    def _fetch_current(self):
        if self.scanner is None:
            raise RuntimeError("scanner is not set")
        try:
            res = self.scanner.current()
            header = self.scanner.stream_header(res.pop("root", None))
            res.pop("observation_count", None)
            res["header"] = header
            res["production"] = self.scanner.production_summary(res["observations"])
            self.results["data"]["current"] = res
            self.logger.display(f"  Current:       {len(res['observations'])} observations")
            self._display_header(header)
            # Preview: distinct types (Events sit ahead of Samples in document
            # order), plus the first sequenced observation so a real
            # measurement (spindle/position) always shows.
            preview: list = []
            seen_types: set = set()
            for o in res["observations"]:
                if o["type"] in seen_types:
                    continue
                seen_types.add(o["type"])
                preview.append(o)
                if len(preview) >= 3:
                    break
            first_sample = next(
                (o for o in res["observations"] if o.get("category") == "SAMPLE"), None
            )
            if first_sample and first_sample["type"] not in seen_types:
                preview.append(first_sample)
            for o in preview:
                self.logger.display(f"  Observation:   {o['type']} = {o['value']}")
            for key, value in res["production"].items():
                self.logger.display(f"  Production:    {key} = {value}")
        except Exception as e:
            self.logger.fail(f"/current fetch failed: {e}")
            self.results["success"] = False
            self.results["error"] = f"/current fetch failed: {e}"

    def _fetch_sample(self, count: int):
        if self.scanner is None:
            raise RuntimeError("scanner is not set")
        try:
            res = self.scanner.sample(count)
            header = self.scanner.stream_header(res.pop("root", None))
            res.pop("observation_count", None)
            res["header"] = header
            self.results["data"]["sample"] = res
            self.logger.display(f"  Sample:        {len(res['observations'])} observations")
            self._display_header(header)
            for o in res["observations"][:3]:
                self.logger.display(
                    f"  Observation:   {o['type']} = {o['value']} (seq {o['sequence']})"
                )
        except Exception as e:
            self.logger.fail(f"/sample fetch failed: {e}")
            self.results["success"] = False
            self.results["error"] = f"/sample fetch failed: {e}"

    def _fetch_assets(self):
        if self.scanner is None:
            raise RuntimeError("scanner is not set")
        try:
            res = self.scanner.assets()
            self.results["data"]["assets"] = res
            self.logger.display(f"  Assets:        {res['asset_count']} assets")
            for a in res["assets"][:5]:
                self.logger.display(f"  Asset:         {a['asset_type']} {a['asset_id']}")
        except Exception as e:
            self.logger.fail(f"/assets fetch failed: {e}")
            self.results["success"] = False
            self.results["error"] = f"/assets fetch failed: {e}"

    def _display_header(self, header: dict):
        if not header:
            return
        sender = header.get("sender", "")
        version = header.get("version", "")
        if sender or version:
            self.logger.display(
                f"  Agent:         sender={sender} version={version} "
                f"instanceId={header.get('instance_id', '')}"
            )

    def _analyze_security(self):
        # Cleartext HTTP exposure of production data is the core MTConnect
        # finding; unauthenticated access is the protocol's default posture.
        if not bool(getattr(self.args, "tls", False)):
            self.logger.security_finding(
                "No encryption",
                detail="MTConnect agent exposed over plaintext HTTP - production "
                "data (part counts, programs, operator data) transmitted in "
                "cleartext",
            )
        self.logger.security_finding(
            "No authentication",
            detail="MTConnect agents serve /probe, /current, /sample, /assets "
            "without authentication by specification - production data is "
            "readable by any network peer",
        )

    def _document_gate(self):
        """P1 false-positive guard: success requires a parsed agent document."""
        if not self._mtc_document_seen:
            self.results["success"] = False
            if not self.results.get("error"):
                self.results["error"] = "No MTConnect document received"

    def cleanup(self):
        if self.scanner is not None:
            try:
                self.scanner.disconnect(None)
            except Exception as e:
                self.logger.debug(f"scanner cleanup failed: {e}")
