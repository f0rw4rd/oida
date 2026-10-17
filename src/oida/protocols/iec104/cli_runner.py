#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""IEC 104 NXC-style callable class."""

from oida.connection import NetworkConnection

from oida.protocols.iec104 import IEC104Scanner, _c104

# discover() result keys for operations the operator explicitly asked for;
# each carries its own "success" flag.
_REQUESTED_OPERATIONS = ("write_operation", "reset_process", "param_operation", "clock")


class iec104(NetworkConnection):
    """NXC-style Iec104 scanner (callable)"""

    def __init__(self, args, db, host, *, autostart: bool = True):
        self.protocol_name = "IEC 104"
        self.default_port = 2404
        # Capture the user-supplied port (None when -p is omitted) BEFORE
        # super().__init__(): the base stamps args.port = default_port when
        # unset, erasing the sentinel the TLS default keys on.
        self._user_port = getattr(args, "port", None)
        super().__init__(args, db, host, autostart=autostart)
        self._resolve_default_port()

    def _resolve_default_port(self) -> None:
        """Resolve the effective port: explicit -p wins, else TLS -> 19998, else 2404.

        Runs after the base stamped args.port = default_port over the None
        sentinel; keeps args.port, results["port"] and the logger prefix in
        sync. Idempotent.
        """
        if not hasattr(self, "args"):
            return
        if getattr(self, "_user_port", None) is not None:
            port = self._user_port
        elif getattr(self.args, "tls", False):
            port = 19998
        else:
            port = self.default_port
        self.args.port = port
        if hasattr(self, "results") and self.results.get("port") != port:
            self.results["port"] = port
            extra = getattr(getattr(self, "logger", None), "extra", None)
            if isinstance(extra, dict):
                extra["port"] = port

    # Note: proto_logger() inherited from NetworkConnection base class

    def proto_flow(self):
        """Main Iec104 scanning workflow"""
        # The base autostarts this flow inside super().__init__, before the
        # post-init resolve runs.
        self._resolve_default_port()
        args_dict = self._convert_args_to_dict()
        self.scanner = IEC104Scanner(args_dict)

        range_error = getattr(self.scanner, "station_scan_error", None)
        if range_error:
            self.logger.fail(range_error)
            self.results["success"] = False
            self.results["error"] = range_error
            return

        self.create_conn_obj()
        if not self.conn:
            # create_conn_obj() already recorded the canonical failure
            # (single line + results["error"] with cause) via
            # record_connect_failure(); only success bookkeeping remains.
            self.results["success"] = False
            return

        self.enum_host_info()
        self.print_host_info()
        self._execute_scan()

    def create_conn_obj(self):
        """Create Iec104 connection"""
        transport = "TLS" if getattr(self.args, "tls", False) else "TCP"
        # The [*] Connecting line every adopted protocol prints (GH issue #59).
        # args.port, not default_port: base __init__ stamps the effective
        # default, and an explicit -p must show in the banner (the probe
        # below already used args.port; the banner disagreed with it).
        port = getattr(self.args, "port", self.default_port)
        self.logger.info(f"Connecting via {transport} to {self.host}:{port}")
        self.conn = self.scanner.connect()
        if self.conn:
            self.logger.success(
                f"Connected via {transport} (station CA={self.scanner.common_address})"
            )
        else:
            # c104's connect() returns None for *any* failure (timeout,
            # refused, TLS) - the errno never survives it. A one-shot raw
            # TCP probe recovers the cause so a filtered port stops being
            # mislabeled "refused" (GH issue #59).
            from oida.utils.protocol_helpers import probe_connect_failure_cause

            port = getattr(self.args, "port", self.default_port)
            cause = (
                probe_connect_failure_cause(
                    self.ip, port, timeout=float(getattr(self.args, "timeout", 2) or 2)
                )
                or "unknown"
            )
            self.record_connect_failure(cause, detail=transport, probed=True)

    def enum_host_info(self):
        """Enumerate IEC 104 device information"""
        if not self.conn:
            return

        self.logger.debug("Enumerating device information...")
        try:
            server_info = self.scanner.get_server_info(self.conn)
            self.results["data"]["device_info"] = server_info
        except Exception as e:
            self.logger.warning(f"Device enumeration failed: {e}")
            self.results["data"]["device_info"] = {
                "connected": True,
                "enum_error": str(e),
            }

    def print_host_info(self):
        """Display IEC 104 device information"""
        if getattr(self.args, "quiet", False):
            return

        info = self.results["data"].get("device_info", {})

        # Connection state
        state = info.get("connection_state") or info.get("connection_state_tracked")
        if state:
            self.logger.display(f"    State: {state}")

        # Initialisation cause (e.g. "local_power_on", "remote_reset")
        if info.get("init_cause"):
            self.logger.display(f"    Init Cause: {info['init_cause']}")

        # TLS status
        transport = "TLS" if self.scanner.use_tls else "TCP"
        self.logger.display(f"    Transport: {transport}")

        # Common addresses discovered so far (from spontaneous data during connect)
        with self.scanner._lock:
            stations = sorted(self.scanner._discovered_stations)
            n_points = len(self.scanner._discovered_points)
            type_ids = sorted(self.scanner._raw_type_ids)

        ca = self.scanner.common_address
        if stations:
            ca_list = ", ".join(str(s) for s in stations)
            self.logger.display(f"    Common Address(es): {ca_list}")
        else:
            self.logger.display(f"    Common Address: {ca}")

        # Early discovery stats (spontaneous data received before interrogation)
        if n_points:
            self.logger.display(f"    Points (spontaneous): {n_points}")
        if type_ids:
            self.logger.display(f"    Type IDs (spontaneous): {type_ids}")

    def _execute_scan(self):
        """Execute Iec104 scanning"""
        if not self.conn:
            return
        self.logger.debug("Executing scan...")
        scan_results = self.scanner.discover(self.conn)
        self.results["data"]["scan_results"] = scan_results

        # A bare TCP connect to a wrong-protocol port opens the channel but never
        # yields an IEC 104 APDU. c104's is_connected only reflects the TCP/APCI
        # channel being open, so without this gate the base NetworkConnection.run()
        # defaults success=True and reports a false-positive IEC 104 device
        # (connection-1). Only claim success when the peer actually sent at least
        # one valid APDU (I/U/S-frame, e.g. STARTDT_CON, TESTFR_CON, or data).
        if not self.scanner._apdu_received:
            self.results["success"] = False
            self.results.setdefault("error", "No valid IEC 104 response (not an IEC 104 device)")
            return

        # An operator-requested command (write, reset, parameter, clock sync)
        # that the outstation did not accept is the scan's failure, not a
        # detail buried in data: without this the run reports success and
        # exits 0 after "Command transmission failed".
        for key in _REQUESTED_OPERATIONS:
            op = scan_results.get(key) if isinstance(scan_results, dict) else None
            if isinstance(op, dict) and op.get("success") is False:
                self.results["success"] = False
                if not self.results.get("error"):
                    self.results["error"] = f"{key} failed: {op.get('error') or 'unknown error'}"

        # --fuzz is unsupported (no raw-send in c104): a run that asked only
        # for it did nothing and must fail. When combined with another phase
        # (e.g. --interrogate) that phase still produced data, so the fuzz
        # failure stays recorded in data without failing the whole scan.
        fuzz = scan_results.get("commands") if isinstance(scan_results, dict) else None
        if (
            isinstance(fuzz, dict)
            and fuzz.get("success") is False
            and not scan_results.get("interrogation")
        ):
            self.results["success"] = False
            if not self.results.get("error"):
                self.results["error"] = fuzz.get("error") or "--fuzz is not supported"

    def cleanup(self):
        """Cleanup Iec104 connection"""
        # Signal listen mode to stop (graceful shutdown on KeyboardInterrupt)
        if hasattr(self, "scanner") and hasattr(self.scanner, "_stop_listen"):
            self.scanner._stop_listen.set()
        if self.conn:
            try:
                self.scanner.disconnect(self.conn)
                self.logger.debug("Connection closed")
            except Exception as e:
                self.logger.debug(f"Error closing connection: {e}")

    @staticmethod
    def check_dependencies() -> bool:
        return _c104.is_available
