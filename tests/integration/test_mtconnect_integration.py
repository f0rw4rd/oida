"""
MTConnect Protocol Integration Tests

Tests oida mtconnect scanner against the Docker mock agent
(docker/mocks/services/mtconnect/mock/mtconnect_agent.py).

Mock agent data:
  Device:   "Big Mill 3-axis" uuid="000-001" manufacturer="BigTool"
            3 components (Controller, Axes, Systems), 12 data items
  Current:  AVAILABILITY=AVAILABLE, EXECUTION=ACTIVE, program=part-0421.nc,
            spindle 12450.0 RPM
  Sample:   5-point spindle/execution history at 1 Hz
  Assets:   2 cutting tools (F00-ABC-123, T12-DEF-456)
  Agent:    sender="mock-agent" version="1.7.0.1" instanceId=1730000000

Security posture: no auth (spec default, always reported), plaintext HTTP.

Test Classification Summary
---------------------------------------------------------------------------
Category A (strict -- mock supports, assert success + validate data):  10 tests
Category B (conditional -- mock may not support, accept 0 or 1):        0 tests
Category C (error handling -- assert failure + validate error events):  2 tests
---------------------------------------------------------------------------
"""

from typing import Optional

import pytest

from tests.integration.base_protocol_test import BaseProtocolIntegrationTest
from tests.integration.conftest import MOCK_HOST, check_port_open

pytestmark = [pytest.mark.mtconnect, pytest.mark.xdist_group("mtconnect_service")]


def _all_messages(log) -> str:
    return " ".join(e.get("message", "") for e in log.events).lower()


def _combined_text(result, log=None) -> str:
    parts = [result.combined_output.lower()]
    if log and hasattr(log, "events"):
        parts.append(_all_messages(log))
    return " ".join(parts)


def _assert_log_has_events(result, min_count=1):
    assert result.scan_log is not None, "scan_log should be populated when json_log=True"
    result.scan_log.assert_has_events(min_count=min_count)


def _assert_log_event_structure(log):
    required = {"timestamp", "level", "event_type", "module", "message"}
    for i, event in enumerate(log.events):
        missing = required - set(event.keys())
        assert not missing, f"Event {i} missing fields: {missing}"


@pytest.mark.mtconnect
class TestMTConnectIntegration(BaseProtocolIntegrationTest):
    """Integration tests for the MTConnect agent scanner"""

    @property
    def protocol_name(self) -> str:
        return "mtconnect"

    @property
    def default_port(self) -> int:
        return 5001  # host-mapped port of mtconnect-agent in compose.yml

    @property
    def uses_port_argument(self) -> bool:
        return True

    def get_target(self, host: str = MOCK_HOST, port: Optional[int] = None) -> str:
        actual_port = port if port else self.default_port
        return f"{host}:{actual_port}"

    # ========================================================================
    # Basic Connectivity
    # ========================================================================

    def test_basic_scan_with_port(self, cli_runner, target, port):
        """Probe-only scan connects and reports the device [Category A]"""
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
        _assert_log_has_events(result)
        log = result.scan_log
        _assert_log_event_structure(log)

        text = _combined_text(result, log)
        assert "big mill 3-axis" in text, f"Expected mock device name: {text[:500]}"
        assert "000-001" in text, f"Expected mock device uuid: {text[:500]}"

    def test_service_is_available(self, mock_host, port):
        assert check_port_open(mock_host, port)

    # ========================================================================
    # Device model / probe
    # ========================================================================

    def test_probe_device_model(self, cli_runner, target, port):
        """Default scan fetches the device model with components [Category A]"""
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
        assert "controller" in text
        assert "axes" in text
        assert "systems" in text

    def test_agent_header_identified(self, cli_runner, target, port):
        """Agent sender/version surface in output [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--current",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        text = _combined_text(result, result.scan_log)
        # /current Header attrs are surfaced by stream_header()
        assert "mock-agent" in text or "1.7.0.1" in text, (
            f"Expected agent header identity: {text[:500]}"
        )

    # ========================================================================
    # /current
    # ========================================================================

    def test_current_observations(self, cli_runner, target, port):
        """--current returns live values incl. production summary [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--current",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        text = _combined_text(result, result.scan_log)
        assert "available" in text
        assert "part-0421.nc" in text, f"Expected running program: {text[:500]}"
        assert "12450" in text, f"Expected spindle speed value: {text[:500]}"

    # ========================================================================
    # /sample
    # ========================================================================

    def test_sample_history(self, cli_runner, target, port):
        """--sample returns the bounded history window [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--sample",
            "--count",
            "5",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        text = _combined_text(result, result.scan_log)
        # The mock's 5-point history includes the oldest sample 12110.0
        assert "12110" in text or "12200" in text, (
            f"Expected history values from /sample: {text[:500]}"
        )

    def test_sample_count_clamp(self, cli_runner, target, port):
        """A huge --count is clamped; the scan still succeeds [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--sample",
            "--count",
            "999999",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success

    # ========================================================================
    # /assets
    # ========================================================================

    def test_assets(self, cli_runner, target, port):
        """--assets lists the mock cutting tools [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--assets",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        text = _combined_text(result, result.scan_log)
        assert "f00-abc-123" in text, f"Expected cutting tool asset id: {text[:500]}"
        assert "t12-def-456" in text

    # ========================================================================
    # Security findings
    # ========================================================================

    def test_security_findings(self, cli_runner, target, port):
        """Unauthenticated plaintext exposure is reported [Category A]"""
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
        log = result.scan_log
        security = [e for e in log.events if e.get("event_type") == "security"]
        titles = " ".join(e.get("message", "") for e in security).lower()
        assert "no encryption" in titles, f"Expected plaintext finding: {titles[:300]}"
        assert "no authentication" in titles, f"Expected auth finding: {titles[:300]}"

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
            "--current",
            output=str(out_dir),
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        export_file = out_dir / "mtconnect.json"
        assert export_file.exists()
        records = _json.loads(export_file.read_text())
        rec = records[0]
        assert rec["protocol"].lower() == "mtconnect"
        assert rec["port"] == int(port)
        assert rec["success"] is True
        data = rec.get("data") or {}
        assert "probe" in data
        assert "current" in data

    # ========================================================================
    # Error handling [Category C]
    # ========================================================================

    def test_refused_target_fails_cleanly(self, cli_runner, target, port):
        """Dead port: canonical connect failure, no crash, no false positive [C]"""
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
            assert "refused" in text, f"Expected refused vocabulary: {text[:400]}"

    def test_tls_against_plaintext_server(self, cli_runner, target, port):
        """--tls against a plaintext agent fails cleanly with tls vocabulary [C]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--tls",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert not result.success
        if result.scan_log is not None:
            text = _combined_text(result, result.scan_log)
            assert "tls" in text or "ssl" in text, (
                f"Expected TLS vocabulary for https-against-http failure: {text[:400]}"
            )

    def test_wrong_protocol_target(self, cli_runner, target, port, mock_host):
        """Live non-MTConnect HTTP server fails without refused vocabulary [C]"""
        # The http-mock (8083) is a plain HTTP server with no MTConnect docs.
        result = cli_runner.run(
            self.protocol_name,
            f"{mock_host}:8083",
            "--port",
            "8083",
            format="json",
            timeout=45,
        )
        # Either 404 (protocol mismatch stamped as failure) or an unparseable
        # document - both must report failure, never success.
        assert not result.success, (
            f"Non-MTConnect HTTP server must not report success: {result.stdout[:300]}"
        )
