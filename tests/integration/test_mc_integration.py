"""
MC (Mitsubishi MELSEC) Protocol Integration Tests

Tests oida mc scanner against the Docker mock PLC
(docker/mocks/services/mc/mock/mc_plc.py) on :5010:
  CPU type "Q06UDVCPU" code 0x0263, D100..102 = [4242, -7, 1102],
  M0..5 = [1,0,0,1,0,0].

Remote operations are the state-change surface: the confirm gate is
asserted in both directions and the executed op is verified in the
mock's state file via docker exec.

Security posture: MC carries no authentication - exactly the finding
the scanner reports.

Test Classification Summary
---------------------------------------------------------------------------
Category A (strict -- mock supports, assert success + validate data): 14 tests
Category B (conditional -- mock may not support, accept 0 or 1):       0 tests
Category C (error handling -- assert failure + validate error events):  3 tests
---------------------------------------------------------------------------
"""

import subprocess
from typing import Optional

import pytest

from tests.integration.base_protocol_test import BaseProtocolIntegrationTest
from tests.integration.conftest import MOCK_HOST, MOCK_PORTS, check_port_open

pytestmark = [pytest.mark.mc, pytest.mark.xdist_group("mc_service")]


def _all_messages(log) -> str:
    return " ".join(e.get("message", "") for e in log.events).lower()


def _combined_text(result, log=None) -> str:
    parts = [result.combined_output.lower()]
    if log and hasattr(log, "events"):
        parts.append(_all_messages(log))
    return " ".join(parts)


def _mock_state() -> str:
    """Read the mock's remote-op ledger (needs docker exec)."""
    try:
        out = subprocess.run(
            ["docker", "exec", "mc-plc", "cat", "/tmp/mc_state.txt"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return out.stdout
    except Exception:
        return ""


def _unlock_port(cli_runner, target: str, port: int) -> None:
    """Idempotent port unlock (correct password) between stateful tests.

    The mock keeps remote-password lock state in process memory, exactly as
    a locked Q-CPU port stays locked until a matching 1630 unlock - so any
    test that may leave the port locked calls this first/last.
    """
    cli_runner.run(
        "mc",
        target,
        "--port",
        str(port),
        "--remote-unlock",
        "--mc-password",
        "1234",
        "--confirm",
        format="json",
        timeout=45,
    )


def _clear_mock_state() -> None:
    try:
        subprocess.run(
            ["docker", "exec", "mc-plc", "sh", "-c", ": > /tmp/mc_state.txt"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except Exception:
        pass


@pytest.mark.mc
class TestMcIntegration(BaseProtocolIntegrationTest):
    """Integration tests for the Mitsubishi MC scanner"""

    @property
    def protocol_name(self) -> str:
        return "mc"

    @property
    def default_port(self) -> int:
        return 5010

    @property
    def uses_port_argument(self) -> bool:
        return True

    def get_target(self, host: str = MOCK_HOST, port: Optional[int] = None) -> str:
        actual_port = port if port else self.default_port
        return f"{host}:{actual_port}"

    # ========================================================================
    # Identity and reads
    # ========================================================================

    def test_basic_scan(self, cli_runner, target, port):
        """Scan reads CPU type and code [Category A]"""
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
        assert "q06udvcpu" in text
        assert "0263" in text

    def test_service_is_available(self, mock_host, mock_ports):
        assert check_port_open(mock_host, mock_ports["mc"])

    def test_device_reads(self, cli_runner, target, port):
        """--read-words/--read-bits return the mock register map [A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--read-words",
            "D100:3",
            "--read-bits",
            "M0:6",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        text = _combined_text(result, result.scan_log)
        # 4242 = 0x1092, -7 = 0xFFF9 (client decodes words as signed)
        assert "1092" in text
        assert "100100" in text

    def test_plc_type_pinned(self, cli_runner, target, port):
        """--plc-type is accepted and the scan still succeeds [A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--plc-type",
            "Q",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        text = _combined_text(result, result.scan_log)
        assert "q06udvcpu" in text

    # ========================================================================
    # Remote operations (confirm-gated state change)
    # ========================================================================

    def test_remote_stop_without_confirm_refused(self, cli_runner, target, port):
        """--remote-stop without --confirm must not reach the PLC [A]"""
        _clear_mock_state()
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--remote-stop",
            format="json",
            json_log=True,
            timeout=45,
        )
        text = _combined_text(result, result.scan_log)
        assert "requires --confirm" in text
        assert "remote_stop" not in _mock_state()

    def test_remote_stop_with_confirm_executes(self, cli_runner, target, port):
        """--remote-stop --confirm executes and is recorded by the mock [A]"""
        _clear_mock_state()
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--remote-stop",
            "--confirm",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success, f"Scan failed: {result.stderr}"
        assert "remote_stop" in _mock_state()

    def test_remote_lock_with_confirm_executes(self, cli_runner, target, port):
        """--remote-lock --mc-password --confirm is recorded [A]"""
        _unlock_port(cli_runner, target, port)
        _clear_mock_state()
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--remote-lock",
            "--mc-password",
            "1234",
            "--confirm",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        assert "remote_lock" in _mock_state()
        _unlock_port(cli_runner, target, port)

    def test_remote_run_with_confirm_executes(self, cli_runner, target, port):
        """--remote-run --clear-mode 2 --force-exec --confirm is recorded [A]"""
        _clear_mock_state()
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--remote-run",
            "--clear-mode",
            "2",
            "--force-exec",
            "--confirm",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        assert "remote_run" in _mock_state()

    def test_remote_latchclear_with_confirm_executes(self, cli_runner, target, port):
        """--remote-latchclear --confirm is recorded [A]"""
        _clear_mock_state()
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--remote-latchclear",
            "--confirm",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        assert "remote_latchclear" in _mock_state()

    def test_remote_reset_with_confirm_executes(self, cli_runner, target, port):
        """--remote-reset --confirm is recorded [A]"""
        _clear_mock_state()
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--remote-reset",
            "--confirm",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        assert "remote_reset" in _mock_state()

    def test_remote_pause_with_confirm_executes(self, cli_runner, target, port):
        """--remote-pause --confirm is recorded [A]"""
        _clear_mock_state()
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--remote-pause",
            "--confirm",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        assert "remote_pause" in _mock_state()

    def test_remote_unlock_with_confirm_executes(self, cli_runner, target, port):
        """--remote-unlock --mc-password --confirm is recorded [A]"""
        _unlock_port(cli_runner, target, port)
        _clear_mock_state()
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--remote-unlock",
            "--mc-password",
            "1234",
            "--confirm",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        assert "remote_unlock" in _mock_state()

    def test_remote_unlock_wrong_password_rejected(self, cli_runner, target, port):
        """Wrong --mc-password answers the failure-count end code 0xC810 and
        emits a 'Remote password configured' finding [Category A]"""
        _clear_mock_state()
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--remote-unlock",
            "--mc-password",
            "9999",
            "--confirm",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        assert "remote_unlock" not in _mock_state()
        assert "remote_password_rejected" in _mock_state()
        findings = [e for e in result.scan_log.events if e.get("event_type") == "security"]
        titles = " ".join(e.get("message", "") for e in findings)
        assert "Remote password configured" in titles
        # The failure surfaces as an event too (fail line carries the code).
        text = " ".join(str(e.get("message", "")) for e in result.scan_log.events)
        assert "0xC810" in text

    def test_locked_port_blocks_reads_until_unlock(self, cli_runner, target, port):
        """After --remote-lock, a fresh session's reads answer 0xC201 until a
        matching unlock [Category A]"""
        _clear_mock_state()
        lock = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--remote-lock",
            "--mc-password",
            "1234",
            "--confirm",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert lock.success
        assert "remote_lock" in _mock_state()

        # Fresh session while locked: reads are refused with 0xC201.
        locked = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--read-words",
            "D100:2",
            "--timeout",
            "4",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert "remote_lock" in _mock_state()
        text = " ".join(str(e.get("message", "")) for e in locked.scan_log.events)
        assert "0xC201" in text, f"expected locked-port end code in log: {text[:400]}"

        # A matching unlock from a third session restores reads.
        unlock = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--remote-unlock",
            "--mc-password",
            "1234",
            "--confirm",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert unlock.success
        assert _mock_state().strip().endswith("remote_unlock")
        after = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--read-words",
            "D100:2",
            "--timeout",
            "4",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert after.success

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
        export_file = out_dir / "mc.json"
        assert export_file.exists()
        rec = _json.loads(export_file.read_text())[0]
        assert rec["protocol"].lower() == "mc"
        assert rec["port"] == int(port)
        assert rec["success"] is True
        data = rec.get("data") or {}
        assert data["identity"]["cpu_type"] == "Q06UDVCPU"
        assert data["identity"]["cpu_code"] == "0263"

    # ========================================================================
    # Error handling [Category C]
    # ========================================================================

    def test_dead_port_fails_cleanly(self, cli_runner):
        """Refused TCP port: refused connect failure [Category C]"""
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
        assert "refused" in text

    def test_wrong_protocol_not_connect_failure(self, cli_runner, mock_host):
        """Live HTTP server: parse failure, no refused vocabulary [C]"""
        result = cli_runner.run(
            self.protocol_name,
            f"{mock_host}:{MOCK_PORTS['http_mock']}",
            "--port",
            str(MOCK_PORTS["http_mock"]),
            format="json",
            timeout=45,
        )
        assert not result.success, f"Non-MC server must not report success: {result.stdout[:300]}"
        text = result.combined_output.lower()
        assert "refused" not in text

    def test_bad_device_spec_fails_before_network(self, cli_runner):
        """Malformed --read-words fails with a plain failure stamp [C]"""
        result = cli_runner.run(
            self.protocol_name,
            "127.0.0.1",
            "--port",
            "45672",
            "--read-words",
            "D100:1:2",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert not result.success
        text = _combined_text(result, result.scan_log)
        assert "bad device spec" in text
