"""
IO-Link NXC-style Connection Class (ifm IoT Core, experimental)

Provides the NXC-style callable ``iolink`` class that auto-executes on
instantiation. Read-only ifm IoT Core scan: master identity, port
inventory, device identity, process-data sample. No write path exists.
Not yet checked against a real master.
"""

from typing import Any, Optional

from oida.connection import NetworkConnection
from oida.protocols.iolink.scanner import IOLinkScanner


class iolink(NetworkConnection):
    """IO-Link master HTTP/JSON scanner (NXC-style, read-only)."""

    # True only after the master answered a real IoT Core gettree envelope -
    # a bare TCP connect to any HTTP server must not report success.
    _iolink_document_seen: bool = False

    def __init__(self, args: Any, db: Optional[Any], host: str):
        self.protocol_name = "IO-LINK"
        self.default_port = 80
        self.scanner: Optional[IOLinkScanner] = None
        self._iolink_document_seen: bool = False
        super().__init__(args, db, host)

    def proto_flow(self):
        args = self.args
        port = int(getattr(args, "port", None) or self.default_port)
        timeout = int(getattr(args, "timeout", 10) or 10)

        self.logger.info(f"Connecting to {self.host}:{port}")

        self.scanner = IOLinkScanner(self._convert_args_to_dict())
        self.scanner.configure(self.ip, port, timeout)

        if not self.enum_host_info():
            return

        self.print_host_info()

        self._analyze_security()

        self._document_gate()

    # ── stages ─────────────────────────────────────────────────────────────

    def create_conn_obj(self) -> bool:
        """First read (gettree iolinkmaster) proves a live IoT Core answers."""
        import requests as _requests

        from oida.utils.protocol_helpers import classify_connection_failure

        if self.scanner is None:
            raise RuntimeError("scanner is not set")
        try:
            doc = self.scanner.probe()
        except _requests.exceptions.ConnectionError as e:
            self.record_connect_failure(classify_connection_failure(e), exc=e)
            return False
        except Exception as e:
            # Live server, wrong shape: not a connect failure - stamp and stop.
            self.results["success"] = False
            self.results["error"] = str(e)
            self.logger.fail(str(e))
            return False
        self._iolink_document_seen = True
        self.results["data"]["probe"] = doc
        port = int(getattr(self.args, "port", None) or self.default_port)
        self.logger.success(f"Connected to IO-Link master at {self.host}:{port}")
        return True

    def enum_host_info(self) -> bool:
        if not self.create_conn_obj():
            return False
        probe_doc = self.results["data"].get("probe", {})
        ports = probe_doc.get("ports", [])
        master = probe_doc.get("master", {})
        self.results["data"]["master_info"] = {
            "dialect": probe_doc.get("dialect", ""),
            "vendor": master.get("vendor", ""),
            "productcode": master.get("productcode", ""),
            "serialnumber": master.get("serialnumber", ""),
            "hwrevision": master.get("hwrevision", ""),
            "firmware": master.get("revision", ""),
            "applicationtag": master.get("applicationtag", ""),
            "port_count": probe_doc.get("port_count", 0),
            "connected_devices": probe_doc.get("connected", 0),
        }
        devices = []
        for p in ports:
            if p.get("connected") and p.get("device"):
                dev = p["device"]
                devices.append(
                    {
                        "port": p["port"],
                        "vendorid": dev.get("vendorid", ""),
                        "deviceid": dev.get("deviceid", ""),
                        "product": dev.get("productname", ""),
                        "serial": dev.get("serial", ""),
                        "pdin": dev.get("pdin", ""),
                    }
                )
        self.results["data"]["devices"] = devices
        return True

    def print_host_info(self):
        info = self.results["data"].get("master_info")
        if not info:
            return
        self.logger.display(f"  Dialect:       {info.get('dialect', '')}")
        master = " ".join(
            str(info[k]) for k in ("vendor", "productcode") if info.get(k) not in ("", None)
        )
        if master:
            self.logger.display(f"  Master:        {master}")
        for label, key in (
            ("Serial", "serialnumber"),
            ("Firmware", "firmware"),
            ("Hardware", "hwrevision"),
            ("App tag", "applicationtag"),
        ):
            if info.get(key) not in ("", None):
                self.logger.display(f"  {label + ':':<15}{info[key]}")
        self.logger.display(f"  Ports:         {info.get('port_count', 0)}")
        self.logger.display(f"  Connected:     {info.get('connected_devices', 0)}")
        for d in self.results["data"].get("devices", []):
            self.logger.display(
                f"  Device:        port {d['port']}: {d['product']} "
                f"vendorid={d['vendorid']} deviceid={d['deviceid']} serial={d['serial']}"
            )
        if bool(getattr(self.args, "device_detail", False)):
            # Full per-port table incl. empty ports: status is the raw
            # iolinkdevice/status value (None when the master answered 503).
            for p in self.results["data"].get("probe", {}).get("ports", []):
                if p.get("device"):
                    self.logger.display(
                        f"  Port {p['port']}:       status={p.get('status')} device={p['device']}"
                    )
                else:
                    self.logger.display(
                        f"  Port {p['port']}:       status={p.get('status')} (no device)"
                    )

    def _analyze_security(self):
        # Master engineering interfaces in the field ship unauthenticated
        # plaintext HTTP - configuration and process data readable/writable
        # by any peer. This scanner only reads.
        self.logger.security_finding(
            "No authentication",
            detail="IO-Link master interface exposed without authentication - "
            "port inventory, device identity, and process data readable by "
            "any network peer",
        )
        self.logger.security_finding(
            "No encryption",
            detail="IO-Link master interface served over plaintext HTTP - "
            "sensor/process data transmitted in cleartext",
        )

    def _document_gate(self):
        """P1 false-positive guard: success requires a parsed master document."""
        if not self._iolink_document_seen:
            self.results["success"] = False
            if not self.results.get("error"):
                self.results["error"] = "No IO-Link master document received"

    def cleanup(self):
        if self.scanner is not None:
            try:
                self.scanner.disconnect(None)
            except Exception as e:
                self.logger.debug(f"scanner cleanup failed: {e}")
