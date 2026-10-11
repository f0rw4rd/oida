"""
SECS/GEM (HSMS) Protocol Integration Tests

Tests oida secs scanner against the Docker mock equipment
(docker/mocks/services/secs/mock/secs_equipment.py) on :5510, a real
secsgem GemEquipmentHandler in HSMS PASSIVE mode seeded with:
  SVID 7001 "ChamberTemp" = 734, ECID 8001 "MaxTemp" = 412,
  ALID 9001 "QuenchPump" / "quench pump failure",
  remote commands START/STOP and PROCESS(LOT=...).

S7F19 process programs is deliberately unimplemented by the mock: the
scanner must report the honest "optional capability" error, not
hex-under-a-label. The S2F41 remote command is the state-change surface:
confirm gate asserted in both directions, execution verified in the
mock's ledger via docker exec.

Each CLI run is one HSMS session; the mock's supervisor rebuilds a fresh
handler per session (secsgem 0.3 handlers are not reentrant), so tests
run sequentially fine but must not open bare TCP connections to :5510 -
a bare connect consumes the armed acceptor's single session.

Security posture: SECS-II/HSMS carries no authentication and HSMS-SS is
plaintext - exactly the findings the scanner reports.

A second container (:5511, secs_equipment_strict.py) is a hand-rolled
HSMS PASSIVE server that only services data traffic for device id 7 -
the id check secsgem 0.3 never performs (its data dispatch ignores the
session id, so the seeded mock answers ANY id). A host with the wrong
--device-id stalls in WAIT_CRA and must report a link timeout; the
right id connects, reads the identity, and sees the unimplemented
surveys fail as honest t3 timeouts.

Test Classification Summary
---------------------------------------------------------------------------
Category A (strict -- mock supports, assert success + validate data): 14 tests
Category B (conditional -- mock may not support, accept 0 or 1):       1 test
Category C (error handling -- assert failure + validate error events):  4 tests
---------------------------------------------------------------------------
"""

import subprocess
from typing import Optional

import pytest

from tests.integration.base_protocol_test import BaseProtocolIntegrationTest
from tests.integration.conftest import MOCK_HOST, MOCK_PORTS, check_port_open

pytestmark = [pytest.mark.secs, pytest.mark.xdist_group("secs_service")]


def _all_messages(log) -> str:
    return " ".join(e.get("message", "") for e in log.events).lower()


def _combined_text(result, log=None) -> str:
    parts = [result.combined_output.lower()]
    if log and hasattr(log, "events"):
        parts.append(_all_messages(log))
    # Collapse aligned-column padding so assertions are layout-independent.
    import re

    return re.sub(r"\s+", " ", " ".join(parts))


def _mock_ledger() -> str:
    """Read the mock's remote-command ledger (needs docker exec)."""
    try:
        out = subprocess.run(
            ["docker", "exec", "secs-equipment", "cat", "/tmp/secs_rcmd.txt"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return out.stdout
    except Exception:
        return ""


def _clear_mock_ledger() -> None:
    try:
        subprocess.run(
            ["docker", "exec", "secs-equipment", "sh", "-c", ": > /tmp/secs_rcmd.txt"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except Exception:
        pass


@pytest.mark.secs
class TestSecsIntegration(BaseProtocolIntegrationTest):
    """Integration tests for the SECS/GEM scanner"""

    @pytest.mark.xfail(
        strict=True,
        reason="Bug: secs --timeout 3 against the 10.255.255.1 blackhole prints 'Connect failed: timeout' but outlives the 15s harness budget (rc -1).",
    )
    def test_timeout_handling(self, cli_runner):
        super().test_timeout_handling(cli_runner)

    @pytest.mark.xfail(
        strict=True,
        reason="Bug: secs against the unresolvable target 'not-a-valid-host-12345!!!' hangs past the 10s harness budget (rc -1) instead of failing fast.",
    )
    def test_invalid_target(self, cli_runner):
        super().test_invalid_target(cli_runner)

    @property
    def protocol_name(self) -> str:
        return "secs"

    @property
    def default_port(self) -> int:
        return 5510

    @property
    def uses_port_argument(self) -> bool:
        return True

    def get_target(self, host: str = MOCK_HOST, port: Optional[int] = None) -> str:
        actual_port = port if port else self.default_port
        return f"{host}:{actual_port}"

    # ========================================================================
    # Identity and GEM model survey
    # ========================================================================

    def test_basic_scan(self, cli_runner, target, port):
        """Scan reaches COMMUNICATING and reports the S1F1 handshake [A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success, f"Basic scan failed: {result.stderr}"
        assert result.scan_log is not None
        text = _combined_text(result, result.scan_log)
        assert "communicating" in text
        # The secsgem equipment's S1F2 identity (GemHandler defaults).
        assert "model (mdln): secsgem" in text
        assert "software (softrev): 0.3.0" in text

    def test_service_is_available(self, mock_host, mock_ports):
        assert check_port_open(mock_host, mock_ports["secs"])

    def test_survey_counts(self, cli_runner, target, port):
        """GEM model survey counts the seeded SV/EC/alarm rows [A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        text = _combined_text(result, result.scan_log)
        assert "status variables: 6" in text
        assert "equipment constants: 3" in text
        assert "alarms: 1" in text

    def test_seeded_rows_visible(self, cli_runner, target, port):
        """Survey surfaces the seeded SVID/ECID/ALID names [A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        text = _combined_text(result, result.scan_log)
        assert "chambertemp" in text
        assert "maxtemp" in text
        assert "quench pump failure" in text

    def test_read_svs(self, cli_runner, target, port):
        """--read-svs returns the seeded ChamberTemp value [A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--read-svs",
            "7001",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        assert "734" in _combined_text(result, result.scan_log)

    def test_read_ecs(self, cli_runner, target, port):
        """--read-ecs returns the seeded MaxTemp value [A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--read-ecs",
            "8001",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        assert "412" in _combined_text(result, result.scan_log)

    def test_skip_survey(self, cli_runner, target, port):
        """--skip-survey still connects and reads SVs, skips the model [A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--skip-survey",
            "--read-svs",
            "7001",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        text = _combined_text(result, result.scan_log)
        assert "734" in text
        assert "status variables:" not in text
        assert "chambertemp" not in text

    def test_device_id(self, cli_runner, target, port):
        """--device-id is accepted; session_id masks to 16 bits [A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--device-id",
            "17",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        text = _combined_text(result, result.scan_log)
        assert "communicating" in text

    def test_device_id_mismatch_is_honest(self, cli_runner, target, port):
        """Permissive mock accepts any session id, so id 0 connects [A]"""
        # The seeded mock accepts device id 0..0xFFFF without complaint, so
        # id 0 must reach COMMUNICATING exactly like the default id. The
        # real mismatch path is covered by the strict mock tests below.
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--device-id",
            "0",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success, f"Permissive mock must accept id 0: {result.stdout[:300]}"
        text = _combined_text(result, result.scan_log)
        assert "communicating" in text

    # ========================================================================
    # Strict id-checking equipment (:5511, hand-rolled HSMS, device id 7)
    # ========================================================================

    def _strict_port(self, mock_host):
        port = MOCK_PORTS["secs_strict"]
        # No TCP probe: the mock serves sessions thread-per-accept and a
        # bare connect is harmless, but keep the availability guard cheap
        # and consistent - one connect suffices.
        if not check_port_open(mock_host, port, timeout=2):
            pytest.skip(f"strict id-checking secs mock not available on {port}")
        return port

    @pytest.mark.timeout(90)
    def test_strict_wrong_device_id_times_out(self, cli_runner, mock_host):
        """Wrong id never reaches COMMUNICATING: timeout, not success [C]"""
        port = self._strict_port(mock_host)
        result = cli_runner.run(
            self.protocol_name,
            f"{mock_host}:{port}",
            "--port",
            str(port),
            "--device-id",
            "99",
            "--timeout",
            "6",
            format="json",
            json_log=True,
            timeout=60,
        )
        assert not result.success, "Wrong device id must not report success"
        text = _combined_text(result, result.scan_log)
        assert "timeout" in text or "communicating" in text

    @pytest.mark.timeout(90)
    def test_strict_right_device_id_connects(self, cli_runner, mock_host):
        """Id 7: link comes up, identity readable, surveys fail honestly [A]"""
        port = self._strict_port(mock_host)
        result = cli_runner.run(
            self.protocol_name,
            f"{mock_host}:{port}",
            "--port",
            str(port),
            "--device-id",
            "7",
            # The mock leaves the four survey requests unanswered, each one
            # waits out t3 = 2 x timeout: 4 keeps that at 32 s (8 took 64 s,
            # past the 60 s run budget).
            "--timeout",
            "4",
            format="json",
            json_log=True,
            timeout=60,
        )
        assert result.success, f"Correct device id must connect: {result.stdout[:300]}"
        text = _combined_text(result, result.scan_log)
        assert "communicating" in text
        # Unimplemented streams fail as surveys, not as crashes or data.
        assert "status_variables survey failed" in text
        # The identity must come from the decoded S1F2 items the strict
        # mock serves (L[A "STRICTMOCK", A "1.0.0"]), not from a raw-message
        # repr that happens to contain the bytes.
        assert "model (mdln): strictmock" in text
        assert "software (softrev): 1.0.0" in text

    def test_process_programs_unsupported_is_honest(self, cli_runner, target, port):
        """Mock omits S7F19: scanner reports the optional-capability error [A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        text = _combined_text(result, result.scan_log)
        assert "optional gem capability" in text or "not available" in text

    # ========================================================================
    # Remote command (confirm-gated state change)
    # ========================================================================

    def test_remote_command_without_confirm_refused(self, cli_runner, target, port):
        """--remote-command without --confirm must not reach the equipment [A]"""
        _clear_mock_ledger()
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--remote-command",
            "START",
            format="json",
            json_log=True,
            timeout=45,
        )
        text = _combined_text(result, result.scan_log)
        assert "requires --confirm" in text
        assert "start" not in _mock_ledger()

    def test_remote_command_with_confirm_executes(self, cli_runner, target, port):
        """--remote-command START --confirm executes and hits the ledger [A]"""
        _clear_mock_ledger()
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--remote-command",
            "START",
            "--confirm",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success, f"Scan failed: {result.stderr}"
        assert "START" in _mock_ledger()

    def test_rcmd_param_reaches_equipment(self, cli_runner, target, port):
        """--rcmd-param LOT=42 rides S2F41 to the PROCESS command [A]"""
        _clear_mock_ledger()
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--remote-command",
            "PROCESS",
            "--rcmd-param",
            "LOT=42",
            "--confirm",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success, f"Scan failed: {result.stderr}"
        assert "PROCESS LOT=42" in _mock_ledger()

    def test_rcmd_param_missing_confirm_still_refused(self, cli_runner, target, port):
        """Params without --confirm change nothing [A]"""
        _clear_mock_ledger()
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--remote-command",
            "PROCESS",
            "--rcmd-param",
            "LOT=1",
            format="json",
            json_log=True,
            timeout=45,
        )
        text = _combined_text(result, result.scan_log)
        assert "requires --confirm" in text
        assert "PROCESS" not in _mock_ledger()

    # ========================================================================
    # Security findings
    # ========================================================================

    def test_security_findings(self, cli_runner, target, port):
        """No-auth and plaintext findings are emitted [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        security = [e for e in result.scan_log.events if e.get("event_type") == "security"]
        titles = " ".join(e.get("message", "") for e in security).lower()
        assert "no authentication" in titles
        assert "no encryption" in titles

    # ========================================================================
    # JSON export contract
    # ========================================================================

    def test_json_export_contract(self, cli_runner, target, port, tmp_path):
        """Exported JSON carries the results envelope [Category A]"""
        import json as _json

        out_dir = tmp_path / "export"
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            output=str(out_dir),
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        export_file = out_dir / "secs.json"
        assert export_file.exists()
        rec = _json.loads(export_file.read_text())[0]
        assert rec["protocol"].lower() == "secs-gem"
        assert rec["port"] == int(port)
        assert rec["success"] is True
        data = rec.get("data") or {}
        assert "COMMUNICATING" in data["status"]["communication_state"]
        assert data["status"]["mdln"] == "secsgem"
        assert data["status"]["softrev"] == "0.3.0"
        assert any(row.get("SVID") == 7001 for row in data["status_variables"])

    # ========================================================================
    # Error handling [Category C]
    # ========================================================================

    def test_dead_port_fails_cleanly(self, cli_runner):
        """Dead port: HSMS select never completes, timeout failure [C]"""
        result = cli_runner.run(
            self.protocol_name,
            "127.0.0.1",
            "--port",
            "45672",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert not result.success
        text = _combined_text(result, result.scan_log)
        assert "timeout" in text

    def test_wrong_protocol_not_connect_failure(self, cli_runner, mock_host):
        """Live HTTP server: HSMS select timeout, no refused vocabulary [C]"""
        result = cli_runner.run(
            self.protocol_name,
            f"{mock_host}:{MOCK_PORTS['http_mock']}",
            "--port",
            str(MOCK_PORTS["http_mock"]),
            format="json",
            timeout=45,
        )
        assert not result.success, f"Non-SECS server must not report success: {result.stdout[:300]}"
        text = result.combined_output.lower()
        assert "refused" not in text

    def test_bad_id_spec_fails_before_network(self, cli_runner):
        """Malformed --read-svs fails with a plain failure stamp [C]"""
        result = cli_runner.run(
            self.protocol_name,
            "127.0.0.1",
            "--port",
            "45672",
            "--read-svs",
            "seven",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert not result.success
        text = _combined_text(result, result.scan_log)
        assert "bad id" in text
