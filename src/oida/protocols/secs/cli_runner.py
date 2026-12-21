"""
SECS/GEM (HSMS) NXC-style Connection Class

Provides the NXC-style callable ``secs`` class that auto-executes on
instantiation. Read-only by default: HSMS select + S1F1 identity plus a
GEM model survey. The S2F41 remote command changes equipment state and
runs only behind --confirm.
"""

from typing import Any, Dict, List, Optional

from oida.connection import NetworkConnection
from oida.protocols.secs.scanner import (
    SecsError,
    SecsLinkError,
    SecsScanner,
    SecsTimeoutError,
)


def _parse_id_list(spec: str) -> List[int]:
    """Parse a comma-separated SVID/ECID list."""
    ids: List[int] = []
    for part in (spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            ids.append(int(part, 0))
        except ValueError:
            raise ValueError(f"Bad id '{part}' - expected integers (e.g. 7001,7002)") from None
    if not ids:
        raise ValueError("Empty id list")
    return ids


def _parse_params(pairs: List[str]) -> List[Any]:
    """Parse NAME=VALUE strings for --rcmd-param."""
    params: List[Any] = []
    for pair in pairs or []:
        if "=" not in pair:
            raise ValueError(f"Bad --rcmd-param '{pair}' - expected NAME=VALUE")
        name, _, value = pair.partition("=")
        params.append((name, value))
    return params


class secs(NetworkConnection):
    """SECS/GEM scanner (NXC-style; S2F41 remote command confirm-gated)."""

    # True only after a real SECS-II response parsed - a bare TCP connect
    # to any server must not report success.
    _secs_response_seen: bool = False

    def __init__(self, args: Any, db: Optional[Any], host: str):
        # Display name without '/' - the export envelope's protocol field
        # doubles as a filename component (secs.json) and a test key.
        self.protocol_name = "SECS-GEM"
        self.default_port = 5000
        self.scanner: Optional[SecsScanner] = None
        self._secs_response_seen: bool = False
        super().__init__(args, db, host)

    def proto_flow(self):
        args = self.args
        port = int(getattr(args, "port", None) or self.default_port)
        timeout = float(getattr(args, "timeout", 10) or 10)
        device_id = int(getattr(args, "device_id", 0) or 0)

        # Spec parsing is local: bad specs fail before any network I/O.
        try:
            sv_ids = _parse_id_list(args.read_svs) if getattr(args, "read_svs", None) else None
            ec_ids = _parse_id_list(args.read_ecs) if getattr(args, "read_ecs", None) else None
            params = _parse_params(getattr(args, "rcmd_param", None) or [])
        except ValueError as e:
            # No network I/O happened: plain failure stamp, no connect line.
            self.results["success"] = False
            self.results["error"] = str(e)
            self.logger.fail(str(e))
            return

        self.logger.info(f"Connecting to {self.host}:{port}")

        self.scanner = SecsScanner(self._convert_args_to_dict())
        if self.scanner is None:
            raise RuntimeError("scanner is not set")
        self.scanner.configure(self.ip, port, timeout, device_id)

        if not self.enum_host_info(sv_ids, ec_ids):
            return

        self.print_host_info()

        if not self._execute_remote_command(params):
            return

        self._analyze_security()

        self._document_gate()

    # ── stages ─────────────────────────────────────────────────────────────

    def create_conn_obj(self) -> bool:
        """HSMS select + S1F1 proves a live SECS/GEM peer."""
        port = int(getattr(self.args, "port", None) or self.default_port)
        if self.scanner is None:
            raise RuntimeError("scanner is not set")
        try:
            status = self.scanner.equipment_status()
        except SecsError as e:
            self._classify_secs_error(e)
            return False
        self._secs_response_seen = True
        self.results["data"]["status"] = status
        self.logger.success(f"Connected to SECS/GEM equipment at {self.host}:{port}")
        return True

    def _classify_secs_error(self, e: SecsError) -> None:
        """Map a SecsError to connect-failure vocabulary from its cause chain."""
        import socket as _socket

        from oida.utils.protocol_helpers import classify_connection_failure

        if isinstance(e, SecsTimeoutError):
            self.record_connect_failure("timeout", exc=e.__cause__ or e)
            return
        if isinstance(e, SecsLinkError):
            # Connection refused surfaces as a link error whose cause is the
            # OSError; classify from the chain.
            cause = e.__cause__ or e
            if isinstance(cause, _socket.gaierror):
                # Unresolvable host: fail fast, nothing to retry.
                self.record_connect_failure("unreachable", exc=cause)
                return
            if isinstance(cause, OSError):
                self.record_connect_failure(classify_connection_failure(cause), exc=cause)
                return
            self.record_connect_failure("timeout", exc=e)
            return
        cause = e.__cause__ or e
        if isinstance(cause, (ConnectionRefusedError, ConnectionResetError, BrokenPipeError)):
            self.record_connect_failure(classify_connection_failure(cause), exc=cause)
            return
        if isinstance(cause, (_socket.timeout, TimeoutError)):
            self.record_connect_failure("timeout", exc=cause)
            return
        if isinstance(cause, OSError):
            self.record_connect_failure(classify_connection_failure(cause), exc=cause)
            return
        # Non-SECS server: plain failure, not connect vocabulary.
        self.results["success"] = False
        self.results["error"] = str(e)
        self.logger.fail(str(e))

    def enum_host_info(self, sv_ids=None, ec_ids=None) -> bool:
        if not self.create_conn_obj():
            return False
        if self.scanner is None:
            raise RuntimeError("scanner is not set")
        data = self.results["data"]
        if not bool(getattr(self.args, "skip_survey", False)):
            for key, fn in (
                ("status_variables", self.scanner.list_status_variables),
                ("equipment_constants", self.scanner.list_equipment_constants),
                ("alarms", self.scanner.list_alarms),
                ("process_programs", self.scanner.list_process_programs),
            ):
                entry: Dict[str, Any] = self._survey_read(key, fn)
                if entry is not None:
                    data[key] = entry
        if sv_ids:
            data["sv_values"] = self._run_sv_read(sv_ids)
        if ec_ids:
            data["ec_values"] = self._run_ec_read(ec_ids)
        return True

    def _survey_read(self, key: str, fn) -> Optional[Dict[str, Any]]:
        """Run one survey read; failure is a finding, not a scan failure."""
        try:
            return fn()
        except SecsError as e:
            finding = {"error": str(e)}
            self.logger.fail(f"{key} survey failed: {e}")
            return finding

    def _run_sv_read(self, ids: List[int]) -> Dict[str, Any]:
        if self.scanner is None:
            raise RuntimeError("scanner is not set")
        out: Dict[str, Any] = {"svids": ids, "values": []}
        try:
            out["values"] = self.scanner.read_status_variables(ids)
        except SecsError as e:
            out["error"] = str(e)
            self.logger.fail(f"SV read failed: {e}")
        return out

    def _run_ec_read(self, ids: List[int]) -> Dict[str, Any]:
        if self.scanner is None:
            raise RuntimeError("scanner is not set")
        out: Dict[str, Any] = {"ecids": ids, "values": []}
        try:
            out["values"] = self.scanner.read_equipment_constants(ids)
        except SecsError as e:
            out["error"] = str(e)
            self.logger.fail(f"EC read failed: {e}")
        return out

    def _execute_remote_command(self, params: List[Any]) -> bool:
        """Send the S2F41 remote command if requested; requires --confirm."""
        rcmd = getattr(self.args, "remote_command", None)
        if not rcmd:
            return True
        if not self.require_confirm(f"remote command '{rcmd}' (S2F41)"):
            return False
        if self.scanner is None:
            raise RuntimeError("scanner is not set")
        entry: Dict[str, Any] = {"command": rcmd}
        try:
            entry["result"] = self.scanner.send_remote_command(rcmd, params)
        except SecsError as e:
            entry["error"] = str(e)
            self.logger.fail(f"remote command failed: {e}")
        self.results["data"]["remote_command"] = entry
        return True

    def print_host_info(self):
        status = self.results["data"].get("status") or {}
        if status:
            self.logger.display(f"  Communication state: {status.get('communication_state', '')}")
        if status.get("mdln") is not None:
            self.logger.display(f"  Model (MDLN):         {status['mdln']}")
            self.logger.display(f"  Software (SOFTREV):   {status.get('softrev', '')}")
        elif status.get("identity_error"):
            self.logger.display(f"  Identity (S1F2):      {status['identity_error']}")
        svs = self.results["data"].get("status_variables")
        if isinstance(svs, list):
            self.logger.display(f"  Status variables:     {len(svs)}")
        ecs = self.results["data"].get("equipment_constants")
        if isinstance(ecs, list):
            self.logger.display(f"  Equipment constants:  {len(ecs)}")
        alarms = self.results["data"].get("alarms")
        if isinstance(alarms, list):
            self.logger.display(f"  Alarms:               {len(alarms)}")
        pps = self.results["data"].get("process_programs")
        if isinstance(pps, dict) and "count" in pps:
            self.logger.display(f"  Process programs:     {pps['count']}")
        elif isinstance(pps, dict) and pps.get("error"):
            self.logger.display(f"  Process programs:     {pps['error']}")
        sv_rows = self.results["data"].get("status_variables")
        if isinstance(sv_rows, list) and sv_rows:
            sample = ", ".join(str(row.get("SVNAME", row.get("SVID", "?"))) for row in sv_rows[:8])
            self.logger.display(f"  SV names:             {sample}")
        ec_rows = self.results["data"].get("equipment_constants")
        if isinstance(ec_rows, list) and ec_rows:
            sample = ", ".join(str(row.get("ECNAME", row.get("ECID", "?"))) for row in ec_rows[:8])
            self.logger.display(f"  EC names:             {sample}")
        sv_vals = self.results["data"].get("sv_values")
        if isinstance(sv_vals, dict) and sv_vals.get("values"):
            self.logger.display(f"  SV values:            {sv_vals['values']}")
        ec_vals = self.results["data"].get("ec_values")
        if isinstance(ec_vals, dict) and ec_vals.get("values"):
            self.logger.display(f"  EC values:            {ec_vals['values']}")
        alarm_rows = self.results["data"].get("alarms")
        if isinstance(alarm_rows, list) and alarm_rows:
            sample = ", ".join(str(row.get("ALTX", row.get("ALID", "?"))) for row in alarm_rows[:4])
            self.logger.display(f"  Alarm texts:          {sample}")

    def _analyze_security(self):
        # SECS-II has no authentication: any peer that completes the HSMS
        # select can read the GEM model and (with the gated op above) send
        # equipment remote commands.
        self.logger.security_finding(
            "No authentication",
            detail="SECS-II/HSMS carries no authentication - the GEM model "
            "(status variables, equipment constants, alarms, process programs) "
            "is readable by any network peer that completes the HSMS select, "
            "and S2F41 remote commands are available to it too",
        )
        self.logger.security_finding(
            "No encryption",
            detail="HSMS-SS is plaintext TCP - SECS-II data and any remote "
            "command travel in cleartext",
        )

    def _document_gate(self):
        """P1 false-positive guard: success requires a parsed SECS-II response."""
        if not self._secs_response_seen:
            self.results["success"] = False
            if not self.results["error"]:
                self.results["error"] = "No SECS/GEM response received"

    def cleanup(self):
        if self.scanner is not None:
            try:
                self.scanner.disconnect(None)
            except Exception as e:
                self.logger.debug(f"scanner cleanup failed: {e}")
