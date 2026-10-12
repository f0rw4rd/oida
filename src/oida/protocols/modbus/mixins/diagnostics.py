"""
Modbus Diagnostics Mixin

Handles diagnostic operations (FC 8):
- Echo test
- Read diagnostic register
- Read/clear counters
- Restart communications
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from oida.utils.mixin_protocol import ScannerMixin as _ScannerBase
else:
    _ScannerBase = object


class DiagnosticsMixin(_ScannerBase):
    """Mixin providing Modbus diagnostics operations (FC 8)."""

    # Subfunctions that change device state; each needs --confirm.
    _MUTATING_DIAG = {
        "clear": (
            "--diag clear runs subfunction 0x0A (Clear Counters and Diagnostic "
            "Register) which mutates device state - requires --confirm"
        ),
        "restart": (
            "--diag restart runs subfunction 0x01 (Restart Communications) "
            "which resets device state - requires --confirm"
        ),
    }

    def _handle_diagnostics(self, tests: str):
        """Handle diagnostics (FC 8)"""
        # Gate the mutating subfunctions here, on the runner, so a refusal is
        # stamped on the result (the scanner-side guard only logged, and the
        # run reported success). Refused subtests are dropped; the read-only
        # ones still run.
        if tests and tests != "all":
            kept = []
            for test in tests.split(","):
                if test in self._MUTATING_DIAG and not self.require_confirm(
                    f"--diag {test}", detail=self._MUTATING_DIAG[test]
                ):
                    continue
                kept.append(test)
            if not kept:
                return
            tests = ",".join(kept)
        self.logger.display(f"Running diagnostics: {tests}...")
        diag_data = getattr(self.args, "diag_data", None)
        if diag_data:
            # A non-hex --diag-data must fail the run, not silently fall back to
            # the 0x1234 default: reject it here and stamp the failure so the
            # run reports exit 1 instead of a false success=None -> True.
            try:
                int(diag_data, 16)
            except (ValueError, TypeError):
                self.logger.fail(
                    f"Invalid --diag-data value: {diag_data!r} (expected hex, e.g. 0x1234)"
                )
                self.results["success"] = False
                self.results["error"] = f"Invalid --diag-data value: {diag_data!r}"
                return
        diag_results = self.scanner._run_diagnostics(self.conn, tests, diag_data=diag_data)
        self.results["data"]["diagnostics"] = diag_results

        self.logger.display("[Diagnostics (FC 8)]")
        self.logger.display(f"  Supported: {diag_results.get('supported', False)}")

        if diag_results.get("echo_test"):
            echo = diag_results["echo_test"]
            status = "PASS" if echo.get("match") else "FAIL"
            self.logger.display(f"  Echo Test: {status} (RTT: {echo.get('rtt_ms', 0)}ms)")

        if diag_results.get("diagnostic_register") is not None:
            self.logger.display(
                f"  Diagnostic Register: 0x{diag_results['diagnostic_register']:04X}"
            )

        if diag_results.get("counters"):
            self.logger.display("  Counters:")
            for info in diag_results["counters"].values():
                self.logger.display(f"    {info['name']}: {info['value']}")
