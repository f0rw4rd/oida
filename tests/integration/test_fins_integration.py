"""
FINS Protocol Integration Tests

Tests oida fins scanner against the Docker mock PLC
(docker/mocks/services/fins/mock/fins_plc.py), UDP and TCP on :9610:
  CPU model "CJ2M-CPU31" version "04.10", status run / mode RUN,
  DM100..102 = [10, 20, 30], CIO0 = 0x0005 (bits 0 and 2 set).

A second container (:9611, FINS_FLAVOR=strict) bounds the register map
per area like a real CJ2M: reads crossing an area bound answer FINS end
code 1103 (address range error) - proving the scanner's end-code
translation reaches the user instead of the permissive flavor's
silently-zero words.

Security posture: FINS has no authentication at any layer - exactly the
finding the scanner reports.

Test Classification Summary
---------------------------------------------------------------------------
Category A (strict -- mock supports, assert success + validate data):  10 tests
Category B (conditional -- mock may not support, accept 0 or 1):        0 tests
Category C (error handling -- assert failure + validate error events):  5 tests
---------------------------------------------------------------------------
"""

from typing import Optional

import pytest

from tests.integration.base_protocol_test import BaseProtocolIntegrationTest
from tests.integration.conftest import MOCK_HOST, MOCK_PORTS, check_port_open

pytestmark = [pytest.mark.fins, pytest.mark.xdist_group("fins_service")]


def _all_messages(log) -> str:
    return " ".join(e.get("message", "") for e in log.events).lower()


def _combined_text(result, log=None) -> str:
    parts = [result.combined_output.lower()]
    if log and hasattr(log, "events"):
        parts.append(_all_messages(log))
    return " ".join(parts)


@pytest.mark.fins
class TestFinsIntegration(BaseProtocolIntegrationTest):
    """Integration tests for the Omron FINS scanner"""

    @property
    def protocol_name(self) -> str:
        return "fins"

    @property
    def default_port(self) -> int:
        return 9610

    @property
    def uses_port_argument(self) -> bool:
        return True

    def get_target(self, host: str = MOCK_HOST, port: Optional[int] = None) -> str:
        actual_port = port if port else self.default_port
        return f"{host}:{actual_port}"

    # ========================================================================
    # UDP (default transport)
    # ========================================================================

    def test_basic_scan_udp(self, cli_runner, target, port):
        """UDP scan reads CPU model, version, run status [Category A]"""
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
        assert "cj2m-cpu31" in text
        assert "04.10" in text
        assert "run" in text

    def test_service_is_available(self, mock_host, mock_ports):
        assert check_port_open(mock_host, mock_ports["fins"])

    def test_memory_reads_udp(self, cli_runner, target, port):
        """--read-words/--read-bits return the mock register map [A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--read-words",
            "DM:100:3",
            "--read-bits",
            "CIO:0:0:6",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        text = _combined_text(result, result.scan_log)
        assert "000a 0014 001e" in text
        assert "101000" in text

    # ========================================================================
    # TCP transport
    # ========================================================================

    def test_basic_scan_tcp(self, cli_runner, target, port):
        """FINS/TCP: node handshake then the same reads [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--transport",
            "tcp",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success, f"TCP scan failed: {result.stderr}"
        text = _combined_text(result, result.scan_log)
        assert "cj2m-cpu31" in text
        assert "tcp" in text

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
        export_file = out_dir / "fins.json"
        assert export_file.exists()
        rec = _json.loads(export_file.read_text())[0]
        assert rec["protocol"].lower() == "fins"
        assert rec["port"] == int(port)
        assert rec["success"] is True
        data = rec.get("data") or {}
        assert data["cpu"]["model"] == "CJ2M-CPU31"
        assert data["status"]["mode"] == "RUN"

    # ========================================================================
    # Error handling [Category C]
    # ========================================================================

    def test_silent_udp_times_out_cleanly(self, cli_runner):
        """Dead UDP port: timeout connect failure, no false positive [C]"""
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
        if result.scan_log is not None:
            text = _combined_text(result, result.scan_log)
            assert "timeout" in text

    def test_tcp_refused_fails_cleanly(self, cli_runner):
        """Dead TCP port: refused connect failure [Category C]"""
        result = cli_runner.run(
            self.protocol_name,
            "127.0.0.1",
            "--port",
            "45672",
            "--transport",
            "tcp",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert not result.success
        text = _combined_text(result, result.scan_log)
        assert "refused" in text

    def test_wrong_protocol_tcp_not_connect_failure(self, cli_runner, mock_host):
        """Live HTTP server on TCP: framing failure, no refused vocabulary [C]"""
        result = cli_runner.run(
            self.protocol_name,
            f"{mock_host}:{MOCK_PORTS['http_mock']}",
            "--port",
            str(MOCK_PORTS["http_mock"]),
            "--transport",
            "tcp",
            format="json",
            timeout=45,
        )
        assert not result.success, f"Non-FINS server must not report success: {result.stdout[:300]}"
        text = result.combined_output.lower()
        assert "refused" not in text

    # ========================================================================
    # Strict flavor (:9611) - bounded areas answer real end codes [C]
    # ========================================================================

    def test_strict_out_of_range_read_reports_end_code(self, cli_runner, mock_host):
        """DM read crossing the area bound: 1103 surfaced, not zeros [C]"""
        strict_port = MOCK_PORTS["fins_strict"]
        if not check_port_open(mock_host, strict_port, timeout=2):
            pytest.skip(f"fins strict-flavor mock not available on {strict_port}")
        result = cli_runner.run(
            self.protocol_name,
            f"{mock_host}:{strict_port}",
            "--port",
            str(strict_port),
            # DM length is 5000 in the strict flavor; start at 4999 so the
            # 3-word read crosses the bound.
            "--read-words",
            "DM:4999:3",
            format="json",
            json_log=True,
            timeout=45,
        )
        # A requested read the PLC rejects with an end code is a failed scan
        # (cee0d1be), but the end code must still be surfaced, not zeros.
        assert not result.success
        text = _combined_text(result, result.scan_log)
        assert "0x1103" in text
        assert "address range error" in text

    def test_strict_in_range_read_still_works(self, cli_runner, mock_host):
        """Strict bounds don't break valid reads: DM100..102 unchanged [A]"""
        strict_port = MOCK_PORTS["fins_strict"]
        if not check_port_open(mock_host, strict_port, timeout=2):
            pytest.skip(f"fins strict-flavor mock not available on {strict_port}")
        result = cli_runner.run(
            self.protocol_name,
            f"{mock_host}:{strict_port}",
            "--port",
            str(strict_port),
            "--read-words",
            "DM:100:3",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        text = _combined_text(result, result.scan_log)
        assert "000a 0014 001e" in text
        assert "0x1103" not in text

    def test_strict_area_bound_varies_by_area(self, cli_runner, mock_host):
        """W area (512-word bound) is stricter than DM: 0x1103 at W:510 [C]"""
        strict_port = MOCK_PORTS["fins_strict"]
        if not check_port_open(mock_host, strict_port, timeout=2):
            pytest.skip(f"fins strict-flavor mock not available on {strict_port}")
        result = cli_runner.run(
            self.protocol_name,
            f"{mock_host}:{strict_port}",
            "--port",
            str(strict_port),
            "--read-words",
            "W:510:3",
            format="json",
            json_log=True,
            timeout=45,
        )
        text = _combined_text(result, result.scan_log)
        assert "0x1103" in text
        assert "address range error" in text
