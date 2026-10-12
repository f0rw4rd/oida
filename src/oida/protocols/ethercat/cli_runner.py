#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""EtherCAT NXC-style callable class."""

from typing import Dict, Any

from oida.connection import SerialConnection


from oida.protocols.ethercat import EtherCATScanner

import logging

logger = logging.getLogger(__name__)


class ethercat(SerialConnection):
    """NXC-style Ethercat scanner (callable)"""

    def __init__(self, args, db, host):
        self.protocol_name = "EtherCAT"
        self.default_port = None
        super().__init__(args, db, host)

    # Note: proto_logger() inherited from NetworkConnection base class

    def proto_flow(self) -> None:
        """Main Ethercat scanning workflow"""
        # Validate --scan-range up front: a malformed value makes the scanner
        # constructor raise ValueError (ProtocolParser.parse_address_range),
        # which would otherwise bubble to the generic crash reporter. Convert
        # it to a clean stamped failure before any connection work.
        if not self._validate_scan_range():
            return

        # Refuse write/fuzz operations lacking --confirm. EtherCAT is layer-2:
        # the scanner only gates these inside discover(), which never runs when
        # the interface cannot be opened, so the operator would never see the
        # refusal on an unreachable interface. Emit it up front (the scanner's
        # own confirm gate stays the write-prevention net). This does not abort
        # the run: the read-only discovery still proceeds so a reachable device
        # is enumerated and an unreachable one still reports its connect failure.
        self._refuse_unconfirmed_dangerous()

        # Connect banner first, so every failure path (capability denied,
        # interface dead) reads like the rest of the fleet (GH issue #59).
        self.logger.info(f"Connecting to {self.host}")
        # EtherCAT needs a raw socket; without the capability there is no
        # connect attempt at all, so report the real cause (permission) via
        # the shared vocabulary instead of letting the scanner print a bare
        # "permission_error" line and then a phantom "timeout" for a connect
        # that never happened (GH issue #59).
        from oida.utils.permissions import check_raw_socket_capability

        has_cap, msg = check_raw_socket_capability()
        if not has_cap:
            self.record_connect_failure("permission", detail=msg or "raw socket required")
            return

        # Layer-2 interface validation, same path as every capture protocol
        # (GH #73): the kernel answers before any socket is opened, so a
        # nonexistent interface reports `interface`, not a pysoem open error
        # rescued by a probe that cannot work at layer 2.
        from oida.utils.interface_check import validate_capture_interface

        ok, iface_msg = validate_capture_interface(self.interface)
        if not ok:
            self.record_connect_failure("interface", detail=iface_msg, probed=True)
            return

        args_dict = self._convert_args_to_dict()
        self.scanner = EtherCATScanner(args_dict)

        self.create_conn_obj()
        if not self.conn:
            # create_conn_obj() already recorded the canonical failure via
            # record_connect_failure(); only success bookkeeping remains.
            self.results["success"] = False
            return

        self.enum_host_info()
        self.print_host_info()
        self._execute_scan()

        # The scanner hands back an open master even when config_init()
        # found no slave, so a bare segment would otherwise default to
        # success with nothing discovered.
        if not self.results["data"].get("device_info", {}).get("slave_count", 0):
            self.results["success"] = False
            self.results["error"] = f"no EtherCAT slave answered on {self.interface}"

    def _validate_scan_range(self) -> bool:
        """Reject a malformed --scan-range before the scanner constructor runs.

        Returns True when the run may proceed, False after stamping a clean
        failure (so run() reports success=False and the CLI exits 1 instead of
        emitting a crash report for the ValueError).
        """
        scan_range = getattr(self.args, "scan_range", None)
        if not scan_range:
            return True
        from oida.utils import ProtocolParser

        try:
            ProtocolParser.parse_address_range(scan_range)
        except ValueError as e:
            self.logger.fail(f"Invalid --scan-range '{scan_range}': {e}")
            self.results["success"] = False
            self.results["error"] = f"invalid --scan-range: {e}"
            return False
        return True

    def _refuse_unconfirmed_dangerous(self) -> None:
        """Refuse write/fuzz flags supplied without --confirm.

        Logs the canonical "(requires --confirm)" refusal and stamps the
        result as refused. Intentionally does not return/abort: the read-only
        discovery still runs (see proto_flow). The EtherCATScanner also gates
        each of these inside discover(), so no write is actuated regardless.
        """
        if self._confirm_flag():
            return
        gated = [
            ("sdo_write", "--sdo-write"),
            ("eeprom_write", "--eeprom-write"),
            ("set_alias", "--set-alias"),
            ("set_coe", "--set-coe"),
            ("set_mailbox", "--set-mailbox"),
            ("foe_write", "--foe-write"),
            ("fuzz", "--fuzz"),
        ]
        for dest, flag in gated:
            if getattr(self.args, dest, None):
                self.require_confirm(flag)

    def create_conn_obj(self) -> None:
        """Create Ethercat connection"""
        self.conn = self.scanner.connect()
        if self.conn:
            self.logger.success(f"Connected to EtherCAT device at {self.host}")
        else:
            # The scanner stored the pysoem exception (_last_connect_exc);
            # classify from it instead of a TCP probe - EtherCAT is layer-2,
            # a probe against an interface name can never reach a socket
            # (getaddrinfo fails) and dead-ends at "unknown".
            from oida.utils.protocol_helpers import classify_connection_failure

            exc = getattr(self.scanner, "_last_connect_exc", None)
            if isinstance(exc, BaseException):
                self.record_connect_failure(
                    classify_connection_failure(exc),
                    exc=exc,
                    detail=f"could not open interface {self.interface}",
                    probed=True,
                )
            else:
                # connect() returned None without an exception (e.g. missing
                # capability path in the scanner): no probe - layer-2 has
                # nothing to probe.
                self.record_connect_failure("unknown", probed=True)

    def enum_host_info(self) -> None:
        """Enumerate EtherCAT network information"""
        if not self.conn:
            return

        self.logger.debug("Enumerating network information...")
        try:
            network_info = self.scanner._get_network_info(self.conn)
            self.results["data"]["device_info"] = network_info
            # Confirmed device discovery: at least one EtherCAT slave responded.
            if network_info.get("slave_count", 0) > 0:
                self.logger.security_finding(
                    "No encryption",
                    detail="EtherCAT has no transport encryption",
                )
        except Exception as e:
            self.logger.warning(f"Device enumeration failed: {e}")
            self.results["data"]["device_info"] = {"connected": True, "enum_error": str(e)}

    def print_host_info(self) -> None:
        """Display EtherCAT network information"""
        if getattr(self.args, "quiet", False):
            return

        info = self.results["data"].get("device_info", {})
        interface = info.get("interface", self.interface)

        if info.get("slave_count", 0) > 0:
            self.logger.success(f"EtherCAT Master: {interface}")
            self.logger.display(f"    Slaves: {info['slave_count']}")
            if info.get("cycle_time"):
                self.logger.display(f"    Cycle Time: {info['cycle_time']} ms")
            if info.get("expected_wkc"):
                self.logger.display(f"    Expected WKC: {info['expected_wkc']}")
        else:
            self.logger.display(f"EtherCAT: {interface}")

    def _execute_scan(self) -> None:
        """Execute Ethercat scanning"""
        if not self.conn:
            return
        self.logger.display("Executing scan...")
        scan_results = self.scanner.discover(self.conn)
        self.results["data"]["scan_results"] = scan_results

    def cleanup(self) -> None:
        """Cleanup Ethercat connection"""
        if self.conn:
            try:
                self.scanner.disconnect(self.conn)
                self.conn = None
                self.logger.debug("Connection closed")
            except Exception as e:
                self.conn = None
                self.logger.debug(f"Error closing connection: {e}")

    def _convert_args_to_dict(self) -> Dict[str, Any]:
        """Override to handle special EtherCAT args"""
        result = super()._convert_args_to_dict()
        # Handle --no-emergency-monitor flag (inverts to emergency_monitor)
        result["emergency-monitor"] = not getattr(self.args, "no_emergency_monitor", False)
        # Interface fallback: --interface > target > self.interface
        result["interface"] = (
            getattr(self.args, "interface", None)
            or getattr(self.args, "target", None)
            or self.interface
        )
        return result

    @staticmethod
    def check_dependencies() -> bool:
        try:
            scanner = EtherCATScanner.__new__(EtherCATScanner)
            return scanner.check_dependencies()
        except Exception as e:
            logger.debug(f"Failed to get scanner: {e}")
            return False
