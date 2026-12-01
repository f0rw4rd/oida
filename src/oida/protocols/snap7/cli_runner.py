#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
NXC-Style S7 Connection Class

Auto-executing connection class that follows the NXC pattern.
"""

from typing import Any, List, cast

from oida.connection import NetworkConnection
from oida.protocols.snap7.scanner import Snap7Scanner, _get_block_types
from oida.protocols.snap7.constants import S7MemoryArea

import logging

logger = logging.getLogger(__name__)


class s7(NetworkConnection):
    """NXC-style Snap7 scanner (callable)"""

    def __init__(self, args, db, host):
        self.protocol_name = "S7"
        self.default_port = 102
        super().__init__(args, db, host)

    # Note: proto_logger() inherited from NetworkConnection base class

    def proto_flow(self):
        """Main Snap7 workflow with S7CommPlus engine fork"""
        self.logger.debug("proto_flow: %s:%s", self.host, getattr(self.args, "port", 102))

        forced_s7pp = bool(getattr(self.args, "s7pp", False))
        forced_classic = bool(getattr(self.args, "s7_classic", False))

        engine = "classic"
        if not forced_classic:
            # Probe unless classic was forced. The probe is read-only and
            # dependency-free; in auto mode it picks the engine, in --s7pp
            # mode it supplies the identification and enforces "S7+ only":
            # a classic reply (or transport failure) fails the scan.
            from oida.protocols.snap7.s7plus_probe import probe_s7plus

            probe = probe_s7plus(
                self.ip,
                int(getattr(self.args, "port", 102) or 102),
                timeout=float(getattr(self.args, "timeout", 2) or 2),
            )
            engine = probe.engine
            if engine in ("s7plus", "classic"):
                self.results["data"]["s7_engine"] = engine
            if probe.identification is not None:
                self.results["data"]["s7plus_identification"] = probe.identification.to_dict()
            if forced_s7pp and engine != "s7plus":
                self.logger.fail(f"--s7pp forced but the target is not S7CommPlus ({probe.detail})")
                self.results["success"] = False
                return
            if engine == "s7plus":
                self.logger.display("S7CommPlus protocol detected (S7-1200/1500); using S7+ engine")
            elif engine == "unknown":
                # Transport failure: fall through to the classic connect path,
                # which records the canonical connect failure.
                self.logger.debug("S7+ probe inconclusive (%s); trying classic", probe.detail)
                engine = "classic"
            # classic -> classic engine below, unchanged

        if engine == "s7plus":
            self._proto_flow_s7plus()
            return

        # S7+-only action flags have no classic dispatch branch: fail before
        # connecting instead of silently running nothing (success None -> True).
        s7plus_only = self._classic_unsupported_action()
        if s7plus_only:
            flag = f"--{s7plus_only.replace('_', '-')}"
            self.logger.fail(f"{flag} requires the S7+ engine (S7-1200/1500); not available here")
            self.results["success"] = False
            self.results["error"] = f"{flag} requires the S7+ engine"
            self.results["data"]["classic_unsupported"] = s7plus_only
            return

        args_dict = self._convert_args_to_dict()
        self.scanner = Snap7Scanner(args_dict)

        self.create_conn_obj()
        if not self.conn:
            # create_conn_obj() already recorded the canonical failure via
            # record_connect_failure(); only success bookkeeping remains.
            self.results["success"] = False
            return

        # Check for action commands vs regular scan
        if self._has_action():
            self._execute_action()
        else:
            # Always run discovery on a basic scan. Slot auto-detection only
            # enumerates rack/slot order codes + firmware; it does NOT perform
            # the security analysis (protection level, PUT/GET, encryption, ...)
            # that lives in scanner.discover(), so discover() runs
            # unconditionally regardless of whether the slot was auto-detected.
            self._execute_scan()

    def _proto_flow_s7plus(self):
        """S7CommPlus engine: identification + (optional) session operations."""
        from oida.protocols.snap7.s7plus_scanner import S7PlusScanner

        # -P <existing path> means wordlist on the classic path; the S7+ client
        # has no brute-force support, and passing the path as the legitimation
        # password would be wrong twice over.
        import os

        password = getattr(self.args, "password", None)
        if password and os.path.isfile(str(password)):
            self.logger.fail(
                "Password files are not supported by the S7CommPlus engine "
                "(no brute-force); pass the password value directly"
            )
            self.results["success"] = False
            return

        args_dict = self._convert_args_to_dict()
        self.scanner = S7PlusScanner(args_dict)

        # Identification already collected by the probe in proto_flow; store
        # the probe result on the scanner for identify().
        ident = self.results["data"].get("s7plus_identification")
        if ident and self.scanner.identification is None:
            from oida.protocols.snap7.s7plus_probe import S7PlusIdentification

            self.scanner.identification = S7PlusIdentification(
                protocol_version=ident.get("protocol_version"),
                key_fingerprint=ident.get("key_fingerprint"),
                module_string=ident.get("module_string"),
                firmware=ident.get("firmware"),
            )

        self._execute_s7plus_action()

    def create_conn_obj(self):
        """Create Snap7 connection"""
        import os

        self.logger.info(f"Connecting via ISO-TSAP (TCP/{self.args.port})")
        self.conn = self.scanner.connect()
        if self.conn:
            self.logger.debug(f"Connected to Siemens S7 device at {self.ip}:{self.args.port}")
            self.results["data"]["device_info"] = {"connected": True}

            # Smart -P: if password value is a file path, brute-force with it.
            # Brute-forcing a live PLC is an active, lockout-inducing operation
            # (Siemens account-lockout / SCALANCE SIEM), so gate it behind
            # --confirm exactly like --brute / --default-creds.
            password = getattr(self.args, "password", None)
            if password and os.path.isfile(password):
                if not self._require_confirm("brute"):
                    self.logger.fail(
                        "Refusing password-file brute-force without --confirm "
                        "(use --brute --wordlist <file> --confirm)"
                    )
                    return

                from oida.utils.login_scanner import format_wordlist_source

                self.logger.display(f"Password file detected: {format_wordlist_source(password)}")
                rate_limit = getattr(self.args, "brute_rate", 0.5)
                continue_on_success = getattr(self.args, "continue_on_success", False)
                result = self.scanner.bruteforce_password(
                    self.conn,
                    wordlist_path=password,
                    rate_limit=rate_limit,
                    continue_on_success=continue_on_success,
                )
                if result and result.get("success"):
                    self.results["data"]["password_found"] = result.get("password")
                self._store_action_result(result)
        else:
            # The scanner returns None for any failure, so the errno is lost;
            # a one-shot raw TCP probe recovers the cause for the shared
            # vocabulary (GH issue #59).
            from oida.utils.protocol_helpers import probe_connect_failure_cause

            cause = (
                probe_connect_failure_cause(
                    self.ip,
                    int(getattr(self.args, "port", 102) or 102),
                    timeout=float(getattr(self.args, "timeout", 2) or 2),
                )
                or "unknown"
            )
            self.record_connect_failure(cause, probed=True)

    def enum_host_info(self):
        """Enumerate Siemens S7 device information (NetworkConnection contract)."""
        if not self.conn:
            return

        self.logger.debug("Enumerating device information...")
        try:
            cpu_info = self.scanner._get_cpu_info(self.conn)
            plc_status = self.scanner._get_plc_status(self.conn)
            self.results["data"]["device_info"] = {
                "cpu_info": cpu_info,
                "plc_status": plc_status,
            }
        except Exception as e:
            self.logger.warning(f"Device enumeration failed: {e}")
            self.results["data"]["device_info"] = {
                "connected": True,
                "enum_error": str(e),
            }

    def print_host_info(self):
        """Display Siemens S7 device information (NetworkConnection contract)."""
        if getattr(self.args, "quiet", False):
            return

        info = self.results["data"].get("device_info", {})
        port = getattr(self.args, "port", 102)
        cpu_info = info.get("cpu_info", {})
        plc_status = info.get("plc_status", {})

        if cpu_info.get("module_type"):
            self.logger.success(f"Siemens S7: {self.host}:{port}")
            self.logger.display(f"    Module: {cpu_info.get('module_type', 'Unknown')}")
            if cpu_info.get("s7_series"):
                self.logger.display(f"    Series: {cpu_info['s7_series']}")
            if cpu_info.get("module_name"):
                self.logger.display(f"    Name: {cpu_info['module_name']}")
            if cpu_info.get("serial_number"):
                self.logger.display(f"    Serial: {cpu_info['serial_number']}")
            if plc_status.get("status"):
                self.logger.display(f"    Status: {plc_status['status']}")
        else:
            self.logger.display(f"Siemens S7: {self.host}:{port}")

    def _execute_scan(self):
        """Execute Snap7 scanning (security analysis + discovery)."""
        self.logger.debug("Executing scan")
        if not self.conn:
            return
        scan_results = self.scanner.discover(self.conn)
        self.results["data"]["scan_results"] = scan_results

    # Every action attr the CLI can request, in dispatch order. Single source
    # of truth for _has_action() (classic) and _s7plus_unsupported_action()
    # (S7+ engine): a flag added here but not to _S7PLUS_ACTIONS makes the
    # S7+ engine fail loudly instead of silently ignoring it.
    _ACTION_ATTRS = [
        # CPU Control
        "cpu_stop",
        "cpu_start",
        "cpu_hot_start",
        "restart",
        "copy_ram_to_rom",
        "compress",
        # Block Ops
        "list_blocks",
        "list_blocks_of_type",
        "upload_db",
        "upload_block",
        "browse",
        "explore_xml",
        "explore_tree",
        "refresh_catalog",
        "invalidate_catalog",
        "read_tag",
        "resolve_tag",
        "write_tag",
        "read_db_multi",
        "write_db_multi",
        "subscribe_alarms",
        "download_db",
        "delete_block",
        # Memory Read
        "read_inputs",
        "read_outputs",
        "read_markers",
        "read_timers",
        "read_counters",
        "read_db",
        "dump_db",
        # Memory Write
        "write_db",
        "write_markers",
        "write_outputs",
        "write_inputs",
        "write_timers",
        "write_counters",
        "db_fill",
        "test_write",
        # DateTime
        "get_datetime",
        "set_datetime",
        "sync_datetime",
        # Info
        "info",
        "list_szl",
        "enumerate_szl",
        "read_szl_id",
        # Block Info
        "get_block_info",
        # Discovery
        "enumerate_dbs",
        "test_memory_areas",
        "scan_programs",
        # Auth
        "null_password",
        "default_creds",
        "brute",
        "logout",
        # Audit
        "audit",
        "audit_quick",
        # Fuzzing
        "fuzz",
        # Monitor
        "monitor",
    ]

    # Action flags only the S7CommPlus engine implements; the classic engine
    # has no dispatch branch for them.
    _S7PLUS_ONLY_ACTIONS = (
        "browse",
        "explore_xml",
        "explore_tree",
        "refresh_catalog",
        "invalidate_catalog",
        "read_tag",
        "resolve_tag",
        "write_tag",
        "read_db_multi",
        "write_db_multi",
        "subscribe_alarms",
    )

    def _classic_unsupported_action(self):
        """First requested S7+-only action flag, or None."""
        for attr in self._S7PLUS_ONLY_ACTIONS:
            if self._attr_set(self.args, attr):
                return attr
        return None

    def _has_action(self) -> bool:
        """Check if an action command was requested"""
        return bool(self._has_action_attrs())

    # Actions that modify PLC state and require --confirm
    DANGEROUS_ACTIONS = frozenset(
        {
            "cpu_stop",
            "cpu_start",
            "cpu_hot_start",
            "restart",
            "copy_ram_to_rom",
            "compress",
            "download_db",
            "delete_block",
            "write_db",
            "write_markers",
            "write_outputs",
            "write_inputs",
            "write_timers",
            "write_counters",
            "db_fill",
            "write_tag",
            "write_db_multi",
            # --test-write writes each probed value back unchanged, but still
            # issues active write PDUs against the PLC.
            "test_write",
            "set_datetime",
            "sync_datetime",
            # Brute-force probes trip Siemens account-lockout / SCALANCE SIEM.
            "brute",
            "default_creds",
            # --audit issues a sequence of writes against the PLC. Operator
            # opted into a confirm-gated audit on 2026-06-03.
            "audit",
            "audit_quick",
        }
    )

    def _require_confirm(self, action: str) -> bool:
        """Check --confirm flag for dangerous operations. Returns True if allowed."""
        if action not in self.DANGEROUS_ACTIONS:
            return True
        if self._confirm_flag():
            return True
        self.logger.fail(
            f"--{action.replace('_', '-')} requires --confirm flag (DANGEROUS operation)"
        )
        # Refusal must be an unambiguous non-success: without this the base class's
        # None->True default would report a refused dangerous op as a success.
        self.results["success"] = False
        self.results["data"]["refused"] = f"--{action.replace('_', '-')} requires --confirm"
        return False

    def _execute_action(self):
        """Execute requested action command using dispatch table pattern"""
        self.logger.debug("Executing action")
        # Simple boolean actions: attr -> (message, scanner_method)
        simple_actions = {
            "cpu_stop": ("Executing CPU STOP...", "cpu_stop"),
            # --cpu-start is the benign "resume execution" the help promises, so
            # it maps to a HOT start (preserves retentive/retain memory). The
            # destructive COLD start (reinitializes the CPU, wipes retentive
            # memory) stays under --restart, which reads as such.
            "cpu_start": ("Executing CPU HOT START...", "cpu_hot_start"),
            "restart": ("Executing CPU RESTART (cold restart)...", "cpu_cold_start"),
            "cpu_hot_start": ("Executing CPU HOT START...", "cpu_hot_start"),
            "copy_ram_to_rom": ("Copying RAM to ROM...", "copy_ram_to_rom"),
            "compress": ("Compressing memory...", "compress_memory"),
            "list_blocks": ("Listing blocks...", "list_blocks"),
            "get_datetime": ("Getting PLC datetime...", "get_plc_datetime"),
            "sync_datetime": ("Syncing PLC datetime with host...", "sync_plc_datetime"),
            "info": ("Getting device info...", "info_action"),
            "enumerate_dbs": ("Enumerating data blocks...", "enumerate_dbs_action"),
            "test_memory_areas": (
                "Testing memory area access...",
                "test_memory_areas_action",
            ),
            "scan_programs": ("Scanning programs...", "scan_programs_action"),
            "list_szl": ("Listing SZL IDs...", "list_szl_ids"),
            "enumerate_szl": ("Enumerating SZL data...", "enumerate_szl"),
        }

        # Check simple boolean actions first
        for attr, (message, method_name) in simple_actions.items():
            if getattr(self.args, attr, False):
                if not self._require_confirm(attr):
                    return
                self.logger.display(message)
                result = getattr(self.scanner, method_name)(self.conn)
                self._store_action_result(result)
                return

        # Check complex actions that need special handling
        result = self._execute_complex_action()
        if result is not None:
            self._store_action_result(result)

    def _store_action_result(self, result):
        """Store action result in results dict"""
        if result:
            self.results["data"]["action_result"] = result
            if not result.get("success", True):
                self.results["success"] = False

    # ------------------------------------------------------------------
    # S7CommPlus engine (S7-1200/1500)
    # ------------------------------------------------------------------

    # Area write actions gated by --confirm under the S7+ engine (same set as
    # DANGEROUS_ACTIONS restricted to what S7+ implements).
    _S7PLUS_GATED_AREA_ACTIONS = (
        "write_markers",
        "write_outputs",
        "write_inputs",
        "write_timers",
        "write_counters",
    )

    # Actions the S7+ engine supports (classic-only actions get a loud
    # not-supported failure instead of silence).
    _S7PLUS_ACTIONS = frozenset(
        {
            "info",
            "enumerate_dbs",
            "read_db",
            "dump_db",
            "write_db",
            "cpu_stop",
            "cpu_start",
            # memory areas (I/Q/M; timers/counters via native RIDs)
            "read_inputs",
            "read_outputs",
            "read_markers",
            "read_timers",
            "read_counters",
            "write_markers",
            "write_outputs",
            "write_inputs",
            "write_timers",
            "write_counters",
            # blocks
            "upload_db",
            "upload_block",
            "download_db",
            # symbolic access (OMS object tree)
            "browse",
            "explore_xml",
            "explore_tree",
            "refresh_catalog",
            "invalidate_catalog",
            "read_tag",
            "resolve_tag",
            "write_tag",
            # batched DB I/O
            "read_db_multi",
            "write_db_multi",
            # alarm subscriptions
            "subscribe_alarms",
            # auth probing
            "null_password",
        }
    )

    def _execute_s7plus_action(self):
        """Route actions for the S7CommPlus engine. Identification (from the
        probe, no session needed) always lands in results; session ops open
        the S7+ client and fail the scan when the PLC refuses the session."""
        ident = self.results["data"].get("s7plus_identification") or {}
        unsupported = self._s7plus_unsupported_action()
        if unsupported:
            self.logger.fail(
                f"--{unsupported.replace('_', '-')} is not supported by the "
                "S7CommPlus engine (classic S7comm only)"
            )
            self.results["success"] = False
            self.results["data"]["s7plus_unsupported"] = unsupported
            return

        wants_session = bool(
            getattr(self.args, "enumerate_dbs", False)
            or getattr(self.args, "cpu_stop", False)
            or getattr(self.args, "cpu_start", False)
            or getattr(self.args, "null_password", False)
            or getattr(self.args, "browse", False)
            or any(
                self._attr_set(self.args, a)
                for a in (
                    "read_db",
                    "dump_db",
                    "write_db",
                    "read_inputs",
                    "read_outputs",
                    "read_markers",
                    "read_timers",
                    "read_counters",
                    "write_markers",
                    "write_outputs",
                    "write_inputs",
                    "write_timers",
                    "write_counters",
                    "upload_db",
                    "upload_block",
                    "download_db",
                    "explore_xml",
                    "explore_tree",
                    "refresh_catalog",
                    "invalidate_catalog",
                    "read_tag",
                    "resolve_tag",
                    "write_tag",
                    "read_db_multi",
                    "write_db_multi",
                    "subscribe_alarms",
                )
            )
        )
        if not ident and not wants_session:
            # Probe answered S7+ but produced no identification and no action:
            # nothing was scanned, so this cannot count as success.
            self.logger.fail("S7CommPlus detected but no identification captured")
            self.results["success"] = False
            return

        # Confirm gates fire BEFORE the session attempt: refusing a write on
        # a locked PLC must report the refusal, not a session error, and must
        # not burn a connect against the device.
        for attr in (
            "write_db",
            "write_tag",
            "write_db_multi",
            "download_db",
            "cpu_stop",
            "cpu_start",
            *self._S7PLUS_GATED_AREA_ACTIONS,
        ):
            if self._attr_set(self.args, attr) and not self._require_confirm(attr):
                return

        if wants_session:
            if not self._s7plus_connect():
                return
            self._s7plus_session_action()
        elif ident:
            self.logger.success(
                "S7CommPlus identification: %s (FW %s)",
                ident.get("order_code") or ident.get("module_string") or "unknown",
                ident.get("firmware") or "unknown",
            )
            if ident.get("family_only_key_id"):
                self.logger.security_finding(
                    "SessionKey family-only advertisement",
                    f"PLC advertises SessionKey family {ident.get('key_family')} only; "
                    "full sessions require a V3 SessionKey (locked firmware)",
                    category="ACCESS_CONTROL",
                )

    def _s7plus_unsupported_action(self):
        """First requested action the S7+ engine does not implement, or None."""
        for attr in self._has_action_attrs():
            if attr not in self._S7PLUS_ACTIONS:
                return attr
        return None

    def _has_action_attrs(self):
        """The action attrs that are actually set on args (ordered).

        Identity check, not equality: dump_db=0 (DB0) is a real request and
        must not be filtered by 0 == False.
        """
        return [a for a in self._ACTION_ATTRS if self._attr_set(self.args, a)]

    @staticmethod
    def _attr_set(args, attr: str) -> bool:
        """True when an action attr is set: identity check, not truthiness
        (dump_db=0 / upload_db=0 are real DB0 requests; "" is not a spec)."""
        val = getattr(args, attr, None)
        return val is not None and val is not False and val != ""

    def _s7plus_connect(self) -> bool:
        """Open the S7+ session client; stamp failure on error. Returns success."""

        if not self.scanner or not self.scanner.check_dependencies():
            self.logger.fail(
                "S7CommPlus session operations require the s7commplus library "
                "(pip install oida-ics[s7])"
            )
            self.results["success"] = False
            return False
        try:
            scanner = cast(Any, self.scanner)  # S7PlusScanner on the S7+ branch
            self.conn = scanner.connect(self.ip, int(getattr(self.args, "port", 102) or 102))
            self.results["data"]["device_info"] = {"connected": True, "engine": "s7plus"}
            if getattr(self.scanner, "tls_negotiated", False):
                self.results["data"]["tls_negotiated"] = True
                self.logger.security_finding(
                    "TLS-only S7CommPlus endpoint",
                    "PLC refused the plaintext session and accepted TLS; "
                    "session operations require the encrypted transport",
                    category="ACCESS_CONTROL",
                )
            return True
        except Exception as exc:  # noqa: BLE001 - session refusal is data, not a crash
            msg = str(exc)
            self.logger.fail(f"S7CommPlus session refused: {exc}")
            self.results["success"] = False
            # The library's legitimation error names the password explicitly
            # (connection.authenticate: "the password was refused"); separate
            # it from transport/SessionKey refusals so -P outcomes are clear.
            if "password was refused" in msg:
                self.results["data"]["password_rejected"] = msg
                self.logger.security_finding(
                    "Password rejected",
                    f"S7CommPlus legitimation refused the supplied password: {msg}",
                    category="AUTHENTICATION",
                )
            else:
                self.results["data"]["session_refused"] = msg
            return False

    def _s7plus_session_action(self):
        if getattr(self.args, "enumerate_dbs", False):
            dbs = self.scanner.list_datablocks()
            self.results["data"]["s7plus"] = {"datablocks": dbs}
            self.logger.display(f"S7+ data blocks: {len(dbs)} found")
            return

        # Identity checks, not truthiness: dump_db=0 is a real DB0 request.
        db_read_requested = False
        if getattr(self.args, "read_db", None) is not None:
            read_spec = self.args.read_db
            parts = str(read_spec).split(":")
            if len(parts) != 3:
                self.logger.fail("Invalid format. Use DB:START:SIZE (e.g., 1:0:100)")
                self.results["success"] = False
                return
            db_num, start, size = (int(p, 0) for p in parts)
            db_read_requested = True
        elif getattr(self.args, "dump_db", None) is not None:
            db_num, start, size = int(str(self.args.dump_db), 0), 0, 1024
            db_read_requested = True
        if db_read_requested:
            try:
                data = self.scanner.db_read(db_num, start, size)
            except Exception as exc:  # noqa: BLE001
                self.logger.fail(f"S7+ DB read failed: {exc}")
                self.results["success"] = False
                return
            self.results["data"]["s7plus"] = {
                "db_read": {"db": db_num, "start": start, "size": size, "data": data.hex()}
            }
            self.logger.display(f"S7+ DB{db_num}[{start}:{start + size}] = {len(data)} bytes")
            return

        if getattr(self.args, "write_db", None):
            if not self._require_confirm("write_db"):
                return
            try:
                data = self._s7plus_parse_write_spec(str(self.args.write_db))
                db_num, start, payload = data
                self.scanner.db_write(db_num, start, payload)
            except ValueError as exc:
                self.logger.fail(str(exc))
                self.results["success"] = False
                return
            except Exception as exc:  # noqa: BLE001
                self.logger.fail(f"S7+ DB write failed: {exc}")
                self.results["success"] = False
                return
            self.results["data"]["s7plus"] = {
                "db_write": {"db": db_num, "start": start, "bytes": len(payload)}
            }
            self.logger.display(f"S7+ DB{db_num} wrote {len(payload)} bytes at {start}")
            return

        # DB download (write): mirrors classic --download-db (mixin
        # block_operations.py:download_db) on the S7+ session path --
        # scanner.db_write, not the library's experimental download_block()
        # (SET_VAR_SUBSTREAMED block framing, whose response carries no
        # per-item result the client parses). Confirm-gated above.
        if getattr(self.args, "download_db", None) is not None:
            from oida.utils.common_types import read_input_bytes

            db_num = getattr(self.args, "db_target", None)
            if db_num is None:
                self.logger.fail("--db-target NUM required for --download-db")
                self.results["success"] = False
                return
            try:
                data = read_input_bytes(self.args.download_db)
            except ValueError as exc:
                self.logger.fail(f"Unsafe file path: {exc}")
                self.results["success"] = False
                return
            except FileNotFoundError:
                self.logger.fail(f"File not found: {self.args.download_db}")
                self.results["success"] = False
                return
            self.logger.warning(
                "Downloading %d bytes to DB%d OVERWRITES the live DB "
                "(S7+ download writes offset 0 without reading it first)",
                len(data),
                db_num,
            )
            try:
                self.scanner.db_write(db_num, 0, data)
            except Exception as exc:  # noqa: BLE001
                self.logger.fail(f"S7+ DB{db_num} download failed: {exc}")
                self.results["success"] = False
                return
            self.results["data"]["s7plus"] = {
                "download": {"type": "DB", "number": db_num, "bytes": len(data)}
            }
            self.logger.display(f"S7+ downloaded {len(data)} bytes to DB{db_num}")
            return

        state_actions = (
            ("cpu_stop", 1, "STOP"),
            ("cpu_start", 2, "RUN"),
        )
        for attr, state, label in state_actions:
            if getattr(self.args, attr, False):
                if not self._require_confirm(attr):
                    return
                try:
                    self.scanner.set_plc_operating_state(state)
                except Exception as exc:  # noqa: BLE001
                    self.logger.fail(f"S7+ CPU {label} failed: {exc}")
                    self.results["success"] = False
                    return
                self.results["data"]["s7plus"] = {"cpu_state_set": label}
                self.logger.display(f"S7+ CPU state set to {label}")
                return

        # Memory areas: -I/-Q/-M/--read-timers/--read-counters read via the
        # native RIDs; --write-* areas carry the same confirm gate as classic.
        area_reads = (
            ("read_inputs", "I"),
            ("read_outputs", "Q"),
            ("read_markers", "M"),
            ("read_timers", "T"),
            ("read_counters", "C"),
        )
        for attr, area in area_reads:
            spec = getattr(self.args, attr, None)
            if not spec:
                continue
            try:
                start, size = self._parse_range(str(spec))
                data = self.scanner.read_area(area, start, size)
            except ValueError as exc:
                self.logger.fail(str(exc))
                self.results["success"] = False
                return
            except Exception as exc:  # noqa: BLE001
                self.logger.fail(f"S7+ {area} area read failed: {exc}")
                self.results["success"] = False
                return
            self.results["data"]["s7plus"] = {
                "area_read": {"area": area, "start": start, "size": size, "data": data.hex()}
            }
            self.logger.display(f"S7+ {area}[{start}:{start + size}] = {len(data)} bytes")
            return

        area_writes = (
            ("write_markers", "M"),
            ("write_outputs", "Q"),
            ("write_inputs", "I"),
            ("write_timers", "T"),
            ("write_counters", "C"),
        )
        for attr, area in area_writes:
            spec = getattr(self.args, attr, None)
            if not spec:
                continue
            if not self._require_confirm(attr):
                return
            try:
                start, payload = self._s7plus_parse_area_write_spec(str(spec))
                self.scanner.write_area(area, start, payload)
            except ValueError as exc:
                self.logger.fail(str(exc))
                self.results["success"] = False
                return
            except Exception as exc:  # noqa: BLE001
                self.logger.fail(f"S7+ {area} area write failed: {exc}")
                self.results["success"] = False
                return
            self.results["data"]["s7plus"] = {
                "area_write": {"area": area, "start": start, "bytes": len(payload)}
            }
            self.logger.display(f"S7+ {area} wrote {len(payload)} bytes at {start}")
            return

        # Block upload: -U reads a DB, --upload-block TYPE:NUM any block type.
        upload_spec = getattr(self.args, "upload_db", None)
        if upload_spec is not None:
            db_num = int(str(upload_spec), 0)
            try:
                data = self.scanner.upload_block("DB", db_num)
            except Exception as exc:  # noqa: BLE001
                self.logger.fail(f"S7+ DB{db_num} upload failed: {exc}")
                self.results["success"] = False
                return
            output_file = getattr(self.args, "output_file", None)
            if output_file:
                if not self._s7plus_write_file(output_file, data):
                    return
            self.results["data"]["s7plus"] = {
                "upload": {"type": "DB", "number": db_num, "bytes": len(data)}
            }
            self.logger.display(f"S7+ uploaded DB{db_num}: {len(data)} bytes")
            return

        upload_block_spec = getattr(self.args, "upload_block", None)
        if upload_block_spec:
            block_type, block_num = self._s7plus_parse_block_spec(
                str(upload_block_spec), "TYPE:NUM (e.g., FB:1)"
            )
            if block_type is None:
                return
            try:
                data = self.scanner.upload_block(block_type, block_num)
            except Exception as exc:  # noqa: BLE001
                self.logger.fail(f"S7+ {block_type}{block_num} upload failed: {exc}")
                self.results["success"] = False
                return
            output_file = getattr(self.args, "output_file", None)
            if output_file:
                if not self._s7plus_write_file(output_file, data):
                    return
            self.results["data"]["s7plus"] = {
                "upload": {"type": block_type, "number": block_num, "bytes": len(data)}
            }
            self.logger.display(f"S7+ uploaded {block_type}{block_num}: {len(data)} bytes")
            return

        if getattr(self.args, "browse", False):
            # Symbol tree: one entry per tag (name, access path, data type).
            try:
                tags = self.scanner.browse()
            except Exception as exc:  # noqa: BLE001
                self.logger.fail(f"S7+ symbol browse failed: {exc}")
                self.results["success"] = False
                return
            self.results["data"]["s7plus"] = {"browse": tags}
            self.logger.display(f"S7+ symbol browse: {len(tags)} tags")
            return

        explore_spec = getattr(self.args, "explore_xml", None)
        if explore_spec is not None:
            try:
                rid = int(str(explore_spec), 0)
            except ValueError:
                self.logger.fail(f"Invalid --explore-xml RID: {explore_spec}")
                self.results["success"] = False
                return
            try:
                xml = self.scanner.explore_xml(rid)
            except Exception as exc:  # noqa: BLE001
                self.logger.fail(f"S7+ explore failed: {exc}")
                self.results["success"] = False
                return
            if xml is None:
                self.logger.fail("S7+ explore returned no compressed XML metadata")
                self.results["success"] = False
                return
            output_file = getattr(self.args, "output_file", None)
            if output_file:
                if not self._s7plus_write_file(output_file, xml.encode("utf-8")):
                    return
            self.results["data"]["s7plus"] = {"explore_xml": {"rid": rid, "chars": len(xml)}}
            self.logger.display(f"S7+ explore RID 0x{rid:X}: {len(xml)} chars of XML")
            return

        if getattr(self.args, "null_password", False):
            # S7+ null-password probe: a session that opens without a password
            # and reports its protection level is the finding.
            try:
                level = self.scanner.get_protection_level()
            except Exception as exc:  # noqa: BLE001
                self.logger.fail(f"S7+ protection level read failed: {exc}")
                self.results["success"] = False
                return
            self.results["data"]["s7plus"] = {"null_password": {"protection_level": level}}
            if level is None:
                self.logger.display("S7+ protection level not reported")
            else:
                self.logger.security_finding(
                    "PLC accessible without password",
                    f"S7CommPlus session established with no password; protection level {level}",
                    category="ACCESS_CONTROL",
                )
            return

        # Batched DB read: DB:START:SIZE,DB:START:SIZE,...
        read_multi_spec = getattr(self.args, "read_db_multi", None)
        if read_multi_spec is not None:
            try:
                items = self._s7plus_parse_read_multi_spec(str(read_multi_spec))
            except ValueError as exc:
                self.logger.fail(str(exc))
                self.results["success"] = False
                return
            try:
                values = self.scanner.db_read_multi(items)
            except Exception as exc:  # noqa: BLE001
                self.logger.fail(f"S7+ batched DB read failed: {exc}")
                self.results["success"] = False
                return
            reads = [
                {"db": db, "start": start, "size": size, "data": data.hex()}
                for (db, start, size), data in zip(items, values)
            ]
            self.results["data"]["s7plus"] = {"db_read_multi": reads}
            self.logger.display(f"S7+ batched read: {len(reads)} region(s)")
            return

        # Batched DB write: DB:START:HEXDATA;DB:START:HEXDATA;...
        write_multi_spec = getattr(self.args, "write_db_multi", None)
        if write_multi_spec is not None:
            if not self._require_confirm("write_db_multi"):
                return
            try:
                from s7commplus.protocol import DataType

                items = self._s7plus_parse_write_multi_spec(str(write_multi_spec), DataType)
            except ValueError as exc:
                self.logger.fail(str(exc))
                self.results["success"] = False
                return
            try:
                self.scanner.db_write_multi(items)
            except Exception as exc:  # noqa: BLE001
                self.logger.fail(f"S7+ batched DB write failed: {exc}")
                self.results["success"] = False
                return
            writes = [
                {"db": db, "start": start, "bytes": len(data)} for db, start, data, _dt in items
            ]
            self.results["data"]["s7plus"] = {"db_write_multi": writes}
            self.logger.display(f"S7+ batched write: {len(writes)} region(s)")
            return

        # Symbolic tag read(s): one or more --read-tag NAME (repeatable or
        # comma-separated). A single name uses the simpler read_tag() path;
        # several use read_tags() so one bad name doesn't fail the batch.
        read_tag_spec = getattr(self.args, "read_tag", None)
        if read_tag_spec:
            names = [n.strip() for group in read_tag_spec for n in group.split(",") if n.strip()]
            if not names:
                self.logger.fail("--read-tag requires at least one tag name")
                self.results["success"] = False
                return
            try:
                if len(names) == 1:
                    data = self.scanner.read_tag(names[0])
                    tags = {"name": names[0], "data": data.hex()}
                else:
                    results = self.scanner.read_tags(names)
                    tags = [
                        {
                            "name": name,
                            "data": res.value.hex() if res.error is None else None,
                            "error": None if res.error is None else str(res.error),
                        }
                        for name, res in zip(names, results)
                    ]
            except Exception as exc:  # noqa: BLE001
                self.logger.fail(f"S7+ tag read failed: {exc}")
                self.results["success"] = False
                return
            self.results["data"]["s7plus"] = {"read_tag": tags}
            if isinstance(tags, list) and all(t["error"] is not None for t in tags):
                # Partial failure is tolerated by design, but a batch where
                # nothing could be read must not report success.
                self.logger.fail("S7+ tag read failed for every requested tag")
                self.results["success"] = False
                self.results["error"] = "tag read failed for every requested tag"
                return
            self.logger.display(f"S7+ read {len(names)} tag(s)")
            return

        resolve_spec = getattr(self.args, "resolve_tag", None)
        if resolve_spec:
            try:
                tag = self.scanner.resolve_tag(resolve_spec)
            except Exception as exc:  # noqa: BLE001
                self.logger.fail(f"S7+ tag resolve failed: {exc}")
                self.results["success"] = False
                return
            self.results["data"]["s7plus"] = {
                "resolve_tag": {
                    "name": tag.name,
                    "access_area": tag.access_area,
                    "lids": list(tag.lids),
                    "softdatatype": str(tag.softdatatype),
                    "datatype": str(tag.datatype) if tag.datatype is not None else None,
                    "symbol_crc": tag.symbol_crc,
                }
            }
            self.logger.display(f"S7+ resolved tag {resolve_spec}")
            return

        write_tag_spec = getattr(self.args, "write_tag", None)
        if write_tag_spec:
            if not self._require_confirm("write_tag"):
                return
            try:
                values = self._s7plus_parse_write_tag_specs(write_tag_spec)
            except ValueError as exc:
                self.logger.fail(str(exc))
                self.results["success"] = False
                return
            try:
                if len(values) == 1:
                    name, data = next(iter(values.items()))
                    self.scanner.write_tag(name, data)
                    outcome = [{"name": name, "success": True}]
                else:
                    results = self.scanner.write_tags(values)
                    outcome = [
                        {"name": res.tag.name, "success": res.success, "error": str(res.error)}
                        if not res.success
                        else {"name": res.tag.name, "success": True}
                        for res in results
                    ]
            except Exception as exc:  # noqa: BLE001
                self.logger.fail(f"S7+ tag write failed: {exc}")
                self.results["success"] = False
                return
            self.results["data"]["s7plus"] = {"write_tag": outcome}
            failed = [o["name"] for o in outcome if not o["success"]]
            if failed:
                # Per-item failures are recorded above; without this stamp the
                # None -> True default would report a partial write as success.
                self.logger.fail(f"S7+ tag write failed for: {', '.join(failed)}")
                self.results["success"] = False
                self.results["error"] = f"tag write failed: {', '.join(failed)}"
                return
            self.logger.display(f"S7+ wrote {len(values)} tag(s)")
            return

        if getattr(self.args, "refresh_catalog", False):
            try:
                catalog = self.scanner.refresh_tag_catalog()
            except Exception as exc:  # noqa: BLE001
                self.logger.fail(f"S7+ catalog refresh failed: {exc}")
                self.results["success"] = False
                return
            count = len(catalog) if catalog is not None else 0
            self.results["data"]["s7plus"] = {"refresh_catalog": {"tags": count}}
            self.logger.display(f"S7+ tag catalog refreshed: {count} tag(s)")
            return

        if getattr(self.args, "invalidate_catalog", False):
            try:
                self.scanner.invalidate_tag_catalog()
            except Exception as exc:  # noqa: BLE001
                self.logger.fail(f"S7+ catalog invalidate failed: {exc}")
                self.results["success"] = False
                return
            self.results["data"]["s7plus"] = {"invalidate_catalog": True}
            self.logger.display("S7+ tag catalog invalidated")
            return

        explore_tree_spec = getattr(self.args, "explore_tree", None)
        if explore_tree_spec is not None:
            try:
                rid = int(str(explore_tree_spec), 0)
            except ValueError:
                self.logger.fail(f"Invalid --explore-tree RID: {explore_tree_spec}")
                self.results["success"] = False
                return
            try:
                raw = self.scanner.explore_tree(rid)
            except Exception as exc:  # noqa: BLE001
                self.logger.fail(f"S7+ explore failed: {exc}")
                self.results["success"] = False
                return
            output_file = getattr(self.args, "output_file", None)
            if output_file:
                if not self._s7plus_write_file(output_file, raw):
                    return
            self.results["data"]["s7plus"] = {
                "explore_tree": {"rid": rid, "bytes": len(raw), "data": raw.hex()}
            }
            self.logger.display(f"S7+ explore RID 0x{rid:X}: {len(raw)} raw bytes")
            return

        if getattr(self.args, "subscribe_alarms", False):
            self._s7plus_subscribe_alarms()
            return

    def _s7plus_parse_write_spec(self, spec: str):
        """--write-db spec: DB:START:HEXDATA or DB:START:STR:... (classic parity)."""
        parts = spec.split(":", 3)
        if len(parts) < 3:
            raise ValueError(
                "Invalid format. Use DB:START:HEXDATA or DB:START:STR:text "
                "(e.g., 1:0:deadbeef or 1:0:STR:hello)"
            )
        db_num, start = int(parts[0], 0), int(parts[1], 0)
        if parts[2].upper() == "STR" and len(parts) == 4:
            payload = parts[3].encode()
        else:
            try:
                payload = bytes.fromhex(parts[2])
            except ValueError:
                raise ValueError(f"Invalid hex data: {parts[2]!r}") from None
        return db_num, start, payload

    def _s7plus_parse_area_write_spec(self, spec: str):
        """--write-{markers,outputs,inputs,...} spec: START:HEXDATA."""
        parts = spec.split(":", 1)
        if len(parts) != 2:
            raise ValueError("Invalid format. Use START:HEXDATA (e.g., 0:FF00)")
        try:
            payload = bytes.fromhex(parts[1])
        except ValueError:
            raise ValueError(f"Invalid hex data: {parts[1]!r}") from None
        return int(parts[0], 0), payload

    def _s7plus_parse_read_multi_spec(self, spec: str) -> list:
        """--read-db-multi spec: DB:START:SIZE,DB:START:SIZE,..."""
        items = []
        for chunk in spec.split(","):
            chunk = chunk.strip()
            if not chunk:
                continue
            parts = chunk.split(":")
            if len(parts) != 3:
                raise ValueError("Invalid format. Use DB:START:SIZE,... (e.g., 1:0:10,2:0:20)")
            try:
                items.append(tuple(int(p, 0) for p in parts))
            except ValueError:
                raise ValueError(f"Invalid DB:START:SIZE triple: {chunk!r}") from None
        if not items:
            raise ValueError("--read-db-multi requires at least one DB:START:SIZE region")
        return items

    def _s7plus_parse_write_multi_spec(self, spec: str, datatype_cls) -> list:
        """--write-db-multi spec: DB:START:HEXDATA;DB:START:HEXDATA;...

        Writes as BLOB, matching the library's own ``db_write`` default --
        a generic byte-range overwrite, not a typed scalar write.
        """
        items = []
        for chunk in spec.split(";"):
            chunk = chunk.strip()
            if not chunk:
                continue
            parts = chunk.split(":", 2)
            if len(parts) != 3:
                raise ValueError(
                    "Invalid format. Use DB:START:HEXDATA;... (e.g., 1:0:deadbeef;2:4:00ff)"
                )
            try:
                db_num, start = int(parts[0], 0), int(parts[1], 0)
            except ValueError:
                raise ValueError(f"Invalid DB or START in: {chunk!r}") from None
            try:
                data = bytes.fromhex(parts[2])
            except ValueError:
                raise ValueError(f"Invalid hex data: {parts[2]!r}") from None
            items.append((db_num, start, data, datatype_cls.BLOB))
        if not items:
            raise ValueError("--write-db-multi requires at least one DB:START:HEXDATA region")
        return items

    def _s7plus_parse_write_tag_specs(self, specs: list) -> dict:
        """--write-tag spec(s): NAME:HEXDATA, one or more (repeatable flag)."""
        values = {}
        for spec in specs:
            parts = spec.split(":", 1)
            if len(parts) != 2 or not parts[0]:
                raise ValueError("Invalid format. Use NAME:HEXDATA (e.g., DB1.val:DEADBEEF)")
            name, hex_data = parts
            try:
                values[name] = bytes.fromhex(hex_data)
            except ValueError:
                raise ValueError(f"Invalid hex data: {hex_data!r}") from None
        if not values:
            raise ValueError("--write-tag requires at least one NAME:HEXDATA pair")
        return values

    def _s7plus_subscribe_alarms(self):
        """--subscribe-alarms: subscribe to PLC alarm events and report
        notifications until --duration elapses (0/unset = one notification).
        Always deletes the subscription on the way out."""
        import time

        duration = getattr(self.args, "duration", None) or 0
        try:
            subscription_id = self.scanner.create_alarm_subscription()
        except Exception as exc:  # noqa: BLE001
            self.logger.fail(f"S7+ alarm subscription failed: {exc}")
            self.results["success"] = False
            return

        notifications = []
        deadline = time.monotonic() + duration if duration > 0 else None
        try:
            while True:
                try:
                    notif = self.scanner.receive_alarm_notification()
                except Exception as exc:  # noqa: BLE001
                    self.logger.fail(f"S7+ alarm notification failed: {exc}")
                    self.results["success"] = False
                    break
                notifications.append(
                    {
                        "sequence_number": notif.sequence_number,
                        "alarms": [
                            {
                                "name": alarm.name,
                                "state": alarm.state,
                                "timestamp": alarm.timestamp,
                            }
                            for alarm in notif.alarms
                        ],
                    }
                )
                self.logger.display(f"S7+ alarm notification: {len(notif.alarms)} alarm(s)")
                if deadline is None or time.monotonic() >= deadline:
                    break
        finally:
            try:
                self.scanner.delete_alarm_subscription(subscription_id)
            except Exception as exc:  # noqa: BLE001
                self.logger.debug(f"S7+ alarm subscription teardown failed: {exc}")

        if self.results.get("success") is False:
            return
        self.results["data"]["s7plus"] = {
            "subscribe_alarms": {"subscription_id": subscription_id, "notifications": notifications}
        }

    def _s7plus_parse_block_spec(self, spec: str, usage: str):
        """TYPE:NUM block spec; returns (type, num) or (None, None) after
        failing the scan with the usage message."""
        parts = spec.split(":")
        if len(parts) != 2:
            self.logger.fail(f"Invalid format. Use {usage}")
            self.results["success"] = False
            return None, None
        block_type = parts[0].upper()
        if block_type not in ("OB", "FB", "FC", "DB", "SFB", "SFC", "SDB"):
            self.logger.fail(f"Unknown block type: {block_type} (OB/FB/FC/DB/SFB/SFC/SDB)")
            self.results["success"] = False
            return None, None
        try:
            return block_type, int(parts[1], 0)
        except ValueError:
            self.logger.fail(f"Invalid block number: {parts[1]!r}")
            self.results["success"] = False
            return None, None

    def _s7plus_write_file(self, output_file: str, data: bytes) -> bool:
        """Write uploaded bytes; fails the scan on error.

        Path policy mirrors the classic upload_db (block_operations.py):
        resolve() anchors relative paths, safe_file_path blocks traversal.
        """
        from pathlib import Path

        from oida.utils.common_types import safe_file_path

        try:
            path = safe_file_path(str(Path(output_file).resolve()))
            Path(path).write_bytes(data)
        except ValueError as exc:
            self.logger.fail(f"Unsafe file path: {exc}")
            self.results["success"] = False
            return False
        except OSError as exc:
            self.logger.fail(f"Cannot write {output_file}: {exc}")
            self.results["success"] = False
            return False
        self.logger.display(f"S7+ wrote {len(data)} bytes to {output_file}")
        return True

    def _execute_complex_action(self):
        """Execute complex actions that need parameter parsing or special handling"""
        # Block operations with parameters
        if getattr(self.args, "list_blocks_of_type", None):
            block_type = self.args.list_blocks_of_type
            self.logger.display(f"Listing {block_type} blocks...")
            return self.scanner.list_blocks_of_type(self.conn, block_type)

        if getattr(self.args, "upload_db", None) is not None:
            return self._action_upload_db()

        if getattr(self.args, "upload_block", None):
            return self._action_upload_block()

        if getattr(self.args, "download_db", None) is not None:
            if not self._require_confirm("download_db"):
                return None
            return self._action_download_db()

        if getattr(self.args, "delete_block", None):
            if not self._require_confirm("delete_block"):
                return None
            return self._action_delete_block()

        # Memory read operations
        if getattr(self.args, "read_inputs", None):
            return self._action_read_memory("read_inputs", "inputs")

        if getattr(self.args, "read_outputs", None):
            return self._action_read_memory("read_outputs", "outputs")

        if getattr(self.args, "read_markers", None):
            return self._action_read_memory("read_markers", "markers")

        if getattr(self.args, "read_timers", None):
            return self._action_read_memory("read_timers", "timers")

        if getattr(self.args, "read_counters", None):
            return self._action_read_memory("read_counters", "counters")

        if getattr(self.args, "read_db", None):
            return self._action_read_db()

        if getattr(self.args, "dump_db", None) is not None:
            db_num = self.args.dump_db
            self.logger.display(f"Dumping DB{db_num}...")
            return self.scanner.dump_db(self.conn, db_num)

        # Memory write operations
        if getattr(self.args, "write_db", None):
            if not self._require_confirm("write_db"):
                return None
            return self._action_write_db()

        if getattr(self.args, "write_markers", None):
            if not self._require_confirm("write_markers"):
                return None
            return self._action_write_memory("write_markers", "M")

        if getattr(self.args, "write_outputs", None):
            if not self._require_confirm("write_outputs"):
                return None
            return self._action_write_memory("write_outputs", "Q")

        if getattr(self.args, "write_inputs", None):
            if not self._require_confirm("write_inputs"):
                return None
            return self._action_write_memory("write_inputs", "I")

        if getattr(self.args, "write_timers", None):
            if not self._require_confirm("write_timers"):
                return None
            return self._action_write_memory("write_timers", "T")

        if getattr(self.args, "write_counters", None):
            if not self._require_confirm("write_counters"):
                return None
            return self._action_write_memory("write_counters", "C")

        if getattr(self.args, "db_fill", None):
            if not self._require_confirm("db_fill"):
                return None
            return self._action_db_fill()

        if getattr(self.args, "test_write", False):
            if not self._require_confirm("test_write"):
                return None
            self.logger.display("Testing write access (writes same value back)...")
            return self.scanner.test_write_access_action(self.conn)

        # Date/Time operations
        if getattr(self.args, "set_datetime", None):
            if not self._require_confirm("set_datetime"):
                return None
            return self._action_set_datetime()

        # SZL operations
        if getattr(self.args, "read_szl_id", None):
            return self._action_read_szl()

        # Block info
        if getattr(self.args, "get_block_info", None):
            return self._action_get_block_info()

        # Auth operations
        if getattr(self.args, "logout", False):
            self.logger.display("Logging out from session...")
            self.scanner.clear_session(self.conn)
            self.logger.success("Logged out (session password cleared)")
            return {"success": True, "action": "logout"}

        if getattr(self.args, "null_password", False):
            result = self.scanner.test_null_password(self.conn)
            if result and result.get("success"):
                self.results["data"]["password_found"] = result.get("password")
            return result

        if getattr(self.args, "default_creds", False):
            if not self._require_confirm("default_creds"):
                return None
            return self._action_default_creds()

        if getattr(self.args, "brute", False):
            if not self._require_confirm("brute"):
                return None
            return self._action_brute()

        # Audit mode -- issues a sequence of unauthenticated writes against
        # the PLC; require --confirm (DESIGN call 2026-06-03).
        if getattr(self.args, "audit", False) or getattr(self.args, "audit_quick", False):
            quick = getattr(self.args, "audit_quick", False)
            action = "audit_quick" if quick else "audit"
            if not self._require_confirm(action):
                return None
            return self.scanner.audit(self.conn, quick=quick)

        # Monitor mode
        if getattr(self.args, "monitor", None):
            return self._action_monitor()

        # Fuzzing
        if getattr(self.args, "fuzz", None):
            self._handle_fuzz()
            return None  # Fuzz handles its own results

        # An action was requested but no branch handled it: never let the
        # None -> True default report that as a success.
        if self._has_action() and self.results.get("success") is None:
            self.results["success"] = False
            self.results["error"] = "requested action is not supported by the classic engine"
        return None

    def _action_upload_db(self):
        """Handle --upload-db action"""
        db_num = self.args.upload_db
        output_file = getattr(self.args, "output_file", None)
        self.logger.display(f"Uploading DB{db_num}...")
        return self.scanner.upload_db(self.conn, db_num, output_file)

    def _action_upload_block(self):
        """Handle --upload-block action"""
        block_spec = self.args.upload_block
        parts = block_spec.split(":")
        if len(parts) != 2:
            self.logger.fail("Invalid format. Use TYPE:NUM (e.g., FB:1)")
            self.results["success"] = False
            return None
        block_type, block_num = parts[0].upper(), int(parts[1])
        output_file = getattr(self.args, "output_file", None)
        self.logger.display(f"Uploading {block_type}{block_num}...")
        return self.scanner.upload_full_block(self.conn, block_type, block_num, output_file)

    def _action_download_db(self):
        """Handle --download-db action"""

        from oida.utils.common_types import read_input_bytes

        input_file = self.args.download_db
        db_num = getattr(self.args, "db_target", None)
        if db_num is None:
            self.logger.fail("--db-target NUM required for --download-db")
            self.results["success"] = False
            return None
        try:
            data = read_input_bytes(input_file)
            self.logger.display(f"Downloading {len(data)} bytes to DB{db_num}...")
            return self.scanner.download_db(self.conn, db_num, data)
        except ValueError as e:
            self.logger.fail(f"Unsafe file path: {e}")
            self.results["success"] = False
            return None
        except FileNotFoundError:
            self.logger.fail(f"File not found: {input_file}")
            self.results["success"] = False
            return None

    def _action_delete_block(self):
        """Handle --delete-block action"""
        block_spec = self.args.delete_block
        parts = block_spec.split(":")
        if len(parts) != 2:
            self.logger.fail("Invalid format. Use TYPE:NUM (e.g., DB:10)")
            self.results["success"] = False
            return None
        block_type, block_num = parts[0].upper(), int(parts[1])
        self.logger.display(f"Deleting {block_type}{block_num}...")
        return self.scanner.delete_block(self.conn, block_type, block_num)

    def _action_read_memory(self, arg_name: str, area_name: str):
        """Handle memory read actions (inputs, outputs, markers, timers, counters)"""
        start, size = self._parse_range(getattr(self.args, arg_name))
        self.logger.display(f"Reading {area_name} {start}:{size}...")
        return getattr(self.scanner, arg_name)(self.conn, start, size)

    def _action_read_db(self):
        """Handle --read-db action"""
        parts = self.args.read_db.split(":")
        if len(parts) != 3:
            self.logger.fail("Invalid format. Use DB:START:SIZE (e.g., 1:0:100)")
            self.results["success"] = False
            return None
        db, start, size = int(parts[0]), int(parts[1]), int(parts[2])
        self.logger.display(f"Reading DB{db} {start}:{size}...")
        return self.scanner.read_db_area(self.conn, db, start, size)

    def _action_write_db(self):
        """Handle --write-db action"""
        parts = self.args.write_db.split(":")
        if len(parts) != 3:
            self.logger.fail("Invalid format. Use DB:START:HEXDATA (e.g., 1:0:DEADBEEF)")
            self.results["success"] = False
            return None
        db, start, hex_data = int(parts[0]), int(parts[1]), parts[2]
        data = bytes.fromhex(hex_data)
        self.logger.display(f"Writing {len(data)} bytes to DB{db}...")
        return self.scanner.write_db_area(self.conn, db, start, data)

    def _action_write_memory(self, arg_name: str, prefix: str):
        """Handle memory write actions (markers, outputs, inputs, timers, counters)"""
        parts = getattr(self.args, arg_name).split(":")
        if len(parts) != 2:
            self.logger.fail("Invalid format. Use START:HEXDATA")
            self.results["success"] = False
            return None
        start, hex_data = int(parts[0]), parts[1]
        data = bytes.fromhex(hex_data)
        self.logger.display(f"Writing {len(data)} bytes to {prefix}{start}...")
        return getattr(self.scanner, arg_name)(self.conn, start, data)

    def _action_db_fill(self):
        """Handle --db-fill action"""
        parts = self.args.db_fill.split(":")
        if len(parts) != 2:
            self.logger.fail("Invalid format. Use DB:BYTE (e.g., 1:00)")
            self.results["success"] = False
            return None
        db_num, fill_byte = int(parts[0]), int(parts[1], 16)
        self.logger.display(f"Filling DB{db_num} with 0x{fill_byte:02X}...")
        return self.scanner.db_fill(self.conn, db_num, fill_byte)

    def _action_set_datetime(self):
        """Handle --set-datetime action"""
        from datetime import datetime

        dt_str = self.args.set_datetime
        try:
            dt = datetime.strptime(dt_str, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            self.logger.fail("Invalid datetime format. Use: YYYY-MM-DD HH:MM:SS")
            self.results["success"] = False
            return None
        self.logger.display(f"Setting PLC datetime to {dt}...")
        return self.scanner.set_plc_datetime(self.conn, dt)

    def _action_read_szl(self):
        """Handle --read-szl-id action"""
        parts = self.args.read_szl_id.split(":")
        if len(parts) != 2:
            self.logger.fail("Invalid format. Use ID:INDEX (e.g., 0x0011:0)")
            self.results["success"] = False
            return None
        szl_id = int(parts[0], 16) if parts[0].startswith("0x") else int(parts[0])
        index = int(parts[1], 16) if parts[1].startswith("0x") else int(parts[1])
        self.logger.display(f"Reading SZL {hex(szl_id)}:{index}...")
        return self.scanner.read_szl(self.conn, szl_id, index)

    def _action_get_block_info(self):
        """Handle --get-block-info action"""
        parts = self.args.get_block_info.split(":")
        if len(parts) != 2:
            self.logger.fail("Invalid format. Use TYPE:NUM (e.g., DB:1)")
            self.results["success"] = False
            return None
        block_type, block_num = parts[0].upper(), int(parts[1])
        self.logger.display(f"Getting {block_type}{block_num} info...")
        return self.scanner.get_block_info(self.conn, block_type, block_num)

    def _action_monitor(self):
        """Handle --monitor action"""
        # --monitor is a store_true trigger (shared monitor-options factory), so
        # self.args.monitor is a bool - the areas to watch come from
        # --monitor-areas (default I,Q,M), NOT from the --monitor flag itself.
        areas = getattr(self.args, "monitor_areas", None) or "I,Q,M"
        # --interval / --duration come from the shared add_monitor_options()
        # factory, so their argparse dests are "interval"/"duration" (not the
        # monitor_* namespace used by snap7's own --monitor-areas/-size/-bits).
        # Reading monitor_interval/monitor_duration always missed and silently
        # fell back to the 0.5s/infinite defaults, so --duration/--interval were
        # ignored and monitor mode never self-terminated.
        interval = getattr(self.args, "interval", None)
        if interval is None:
            interval = 0.5
        size = getattr(self.args, "monitor_size", 16)
        duration = getattr(self.args, "duration", None) or 0
        show_bits = getattr(self.args, "monitor_bits", False)
        return self.scanner.monitor(
            self.conn,
            areas=areas,
            interval=interval,
            size=size,
            duration=duration,
            show_bits=show_bits,
        )

    def _action_default_creds(self):
        """Handle --default-creds action (tests built-in default passwords)"""
        rate_limit = getattr(self.args, "brute_rate", 0.5)
        continue_on_success = getattr(self.args, "continue_on_success", False)
        result = self.scanner.bruteforce_password(
            self.conn, rate_limit=rate_limit, continue_on_success=continue_on_success
        )
        if result and result.get("success"):
            self.results["data"]["password_found"] = result.get("password")
        return result

    def _action_brute(self):
        """Handle --brute action"""
        wordlist = getattr(self.args, "wordlist", None)
        continue_on_success = getattr(self.args, "continue_on_success", False)
        rate_limit = getattr(self.args, "brute_rate", 0.5)
        result = self.scanner.bruteforce_password(
            self.conn,
            wordlist_path=wordlist,
            rate_limit=rate_limit,
            continue_on_success=continue_on_success,
        )
        if result and result.get("success"):
            self.results["data"]["password_found"] = result.get("password")
        return result

    def _parse_range(self, range_str: str) -> tuple:
        """Parse START:SIZE range string"""
        parts = range_str.split(":")
        if len(parts) != 2:
            raise ValueError(f"Invalid range format: {range_str}")
        return int(parts[0]), int(parts[1])

    def _handle_fuzz(self) -> None:
        """Handle fuzzing mode (--fuzz)"""
        mode = getattr(self.args, "fuzz", "db")
        if not mode:
            return

        # Safety check
        if not self.require_confirm(
            "--fuzz", detail="--fuzz requires --confirm flag (DANGEROUS operation)"
        ):
            return
        iterations = getattr(self.args, "fuzz_iterations", 10)

        self.logger.display(f"Starting fuzz mode: {mode} ({iterations} iterations)")

        # Data block fuzzing
        if mode in ("db", "all"):
            self._fuzz_db(iterations)

        # Memory area fuzzing (markers, outputs)
        if mode in ("memory", "all"):
            self._fuzz_memory(iterations)

    def _fuzz_db(self, iterations: int) -> None:
        """Fuzz data block contents"""
        import time
        from oida.utils.fuzzer import fuzz

        fuzz_db_arg = getattr(self.args, "fuzz_db", None)

        if fuzz_db_arg:
            try:
                parts = fuzz_db_arg.split(":")
                if len(parts) != 3:
                    self.logger.fail("Invalid --fuzz-db format. Use DB:START:SIZE")
                    return
                db_num, start, size = int(parts[0]), int(parts[1]), int(parts[2])
                targets = [(db_num, start, size)]
            except ValueError as e:
                self.logger.fail(f"Invalid --fuzz-db: {e}")
                return
        else:
            targets = self._find_accessible_dbs()
            if not targets:
                self.logger.warning("No accessible data blocks found for fuzzing")
                return

        self.logger.display(f"Fuzzing {len(targets)} data block target(s)")

        for db_num, start, size in targets:
            target_id = f"db{db_num}:{start}"

            def read_fn(db=db_num, s=start, sz=size):
                return bytes(self.conn.db_read(db, s, sz))

            def write_fn(data, db=db_num, s=start, sz=size):
                try:
                    write_data = data[:sz].ljust(sz, b"\x00")
                    self.conn.db_write(db, s, write_data)
                    return True
                except Exception as e:
                    self.logger.debug(f"db_write failed: {e}")
                    return False

            original = read_fn()
            successful, failed, anomalies, crashes = 0, 0, 0, 0

            for payload, _desc in fuzz(
                original, count=iterations
            ):  # fuzz() yields (bytes, desc) tuples
                try:
                    if write_fn(payload):
                        successful += 1
                        readback = read_fn()
                        if readback != payload and readback != original:
                            anomalies += 1
                    else:
                        failed += 1
                except Exception:
                    crashes += 1
                time.sleep(0.1)

            if original:
                write_fn(original)

            status = "+" if crashes == 0 and anomalies == 0 else "!"
            self.logger.display(
                f"  [{status}] {target_id}: {successful + failed} tests, "
                f"{successful} writes, {anomalies} anomalies, {crashes} crashes"
            )

    def _find_accessible_dbs(self) -> List[tuple]:
        """Find accessible data blocks for fuzzing"""
        Block = _get_block_types()
        targets = []
        try:
            # Try to enumerate DBs
            max_targets = getattr(self.args, "fuzz_max_targets", 10)
            db_list = self.conn.list_blocks_of_type(Block.DB, 100)
            for db_num in db_list[:max_targets]:
                if db_num > 0:
                    try:
                        # Try to read first 10 bytes
                        self.conn.db_read(db_num, 0, 10)
                        targets.append((db_num, 0, 10))
                    except Exception as e:
                        self.logger.debug(f"DB{db_num} not accessible: {e}")
        except Exception as e:
            self.logger.debug(f"DB enumeration failed, trying common DBs: {e}")
            # Fallback: try common DBs
            for db_num in [1, 2, 10]:
                try:
                    self.conn.db_read(db_num, 0, 10)
                    targets.append((db_num, 0, 10))
                except Exception as e:
                    self.logger.debug(f"DB{db_num} not accessible: {e}")
        return targets

    def _fuzz_area(self, area, size: int, label: str, iterations: int) -> None:
        """Fuzz a single S7 memory area: read original, write mutations, restore."""
        import time
        from oida.utils.fuzzer import fuzz

        try:
            self.conn.read_area(area, 0, 0, size)  # Test read

            def read_area():
                return bytes(self.conn.read_area(area, 0, 0, size))

            def write_area(data):
                try:
                    write_data = data[:size].ljust(size, b"\x00")
                    self.conn.write_area(area, 0, 0, bytearray(write_data))
                    return True
                except Exception as e:
                    self.logger.debug(f"write_area({label}) failed: {e}")
                    return False

            original = read_area()
            successful, failed, anomalies, crashes = 0, 0, 0, 0

            for payload, _desc in fuzz(original, count=iterations):  # fuzz() yields (bytes, desc)
                try:
                    if write_area(payload):
                        successful += 1
                        readback = read_area()
                        if readback != payload and readback != original:
                            anomalies += 1
                    else:
                        failed += 1
                except Exception:
                    crashes += 1
                time.sleep(0.1)

            if original:
                write_area(original)

            status = "+" if crashes == 0 and anomalies == 0 else "!"
            self.logger.display(
                f"  [{status}] {label}: {successful + failed} tests, "
                f"{successful} writes, {anomalies} anomalies, {crashes} crashes"
            )

        except Exception as e:
            self.logger.debug(f"{label} area not accessible: {e}")

    def _fuzz_memory(self, iterations: int) -> None:
        """Fuzz memory areas (markers, outputs)"""
        self.logger.display("Fuzzing memory areas (M, Q)...")
        self._fuzz_area(S7MemoryArea.MK, 10, "M:0-9", iterations)
        self._fuzz_area(S7MemoryArea.PA, 8, "Q:0-7", iterations)

    def cleanup(self):
        """Cleanup Snap7 connection"""
        from oida.protocols.snap7.scanner import _suppress_snap7_logging

        with _suppress_snap7_logging():
            if self.conn:
                try:
                    self.scanner.disconnect(self.conn)
                    self.logger.debug("Connection closed")
                except Exception as e:
                    self.logger.debug(f"Error closing connection: {e}")

    @staticmethod
    def check_dependencies() -> bool:
        from oida.protocols.snap7.scanner import _snap7

        return _snap7.is_available


# Module-level alias for loader discovery
# Maps protocol file name "snap7" to NXC-style class "s7"
snap7 = s7
