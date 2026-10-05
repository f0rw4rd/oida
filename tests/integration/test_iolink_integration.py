"""
IO-Link Protocol Integration Tests

Tests oida iolink scanner against the two Docker mock masters
(docker/mocks/services/iolink/mock/iolink_master.py):
- iotcore dialect on :8085 (ifm IoT Core POST style)
- rest dialect on :8086 (Balluff/Turck GET style)

Mock master data (both dialects share the resolver):
  Ports: 4 (port 1 distance sensor, port 3 pressure sensor, 2/4 empty)
  Port 1 device: vendorid=260 "VVB001 distance sensor" serial=2024-AB-0117
  Port 3 device: vendorid=278 "BNI0057 pressure sensor" serial=B-773411

Security posture: no auth, plaintext HTTP (engineering interface in the
field ships exactly like this - the finding the scanner reports).

Test Classification Summary
---------------------------------------------------------------------------
Category A (strict -- mock supports, assert success + validate data):  10 tests
Category B (conditional -- mock may not support, accept 0 or 1):        0 tests
Category C (error handling -- assert failure + validate error events):  3 tests
---------------------------------------------------------------------------
"""

from typing import Optional

import pytest

from tests.integration.base_protocol_test import BaseProtocolIntegrationTest
from tests.integration.conftest import MOCK_HOST, MOCK_PORTS, check_port_open

pytestmark = [pytest.mark.iolink, pytest.mark.xdist_group("iolink_service")]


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


@pytest.mark.iolink
class TestIOLinkIntegration(BaseProtocolIntegrationTest):
    """Integration tests for the IO-Link master scanner"""

    @property
    def protocol_name(self) -> str:
        return "iolink"

    @property
    def default_port(self) -> int:
        return 8085  # iolink-iotcore-master host port

    @property
    def uses_port_argument(self) -> bool:
        return True

    def get_target(self, host: str = MOCK_HOST, port: Optional[int] = None) -> str:
        actual_port = port if port else self.default_port
        return f"{host}:{actual_port}"

    # ========================================================================
    # Basic Connectivity (iotcore dialect, auto-detect)
    # ========================================================================

    def test_basic_scan_autodetect(self, cli_runner, target, port):
        """Auto-detect connects and reports the master + devices [Category A]"""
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
        _assert_log_event_structure(result.scan_log)

        text = _combined_text(result, result.scan_log)
        assert "iotcore" in text, f"Expected auto-detect to pin iotcore: {text[:500]}"
        assert "vvb001" in text, f"Expected port 1 device: {text[:500]}"
        assert "bni0057" in text, f"Expected port 3 device: {text[:500]}"

    def test_service_is_available(self, mock_host, mock_ports):
        assert check_port_open(mock_host, mock_ports["iolink"])
        assert check_port_open(mock_host, mock_ports["iolink_rest"])

    # ========================================================================
    # Dialect handling
    # ========================================================================

    def test_pinned_iotcore(self, cli_runner, mock_host):
        """--flavor iotcore against the iotcore mock [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            f"{mock_host}:{MOCK_PORTS['iolink']}",
            "--port",
            str(MOCK_PORTS["iolink"]),
            "--flavor",
            "iotcore",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        text = _combined_text(result, result.scan_log)
        assert "iotcore" in text

    def test_rest_dialect(self, cli_runner, mock_host):
        """--flavor rest against the rest mock [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            f"{mock_host}:{MOCK_PORTS['iolink_rest']}",
            "--port",
            str(MOCK_PORTS["iolink_rest"]),
            "--flavor",
            "rest",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        text = _combined_text(result, result.scan_log)
        assert "rest" in text
        assert "vvb001" in text

    def test_rest_autodetect_falls_through(self, cli_runner, mock_host):
        """Auto against the rest mock: POST 405 -> fall through to GET [A]"""
        result = cli_runner.run(
            self.protocol_name,
            f"{mock_host}:{MOCK_PORTS['iolink_rest']}",
            "--port",
            str(MOCK_PORTS["iolink_rest"]),
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        text = _combined_text(result, result.scan_log)
        assert "vvb001" in text, f"Autodetect must reach the rest walk: {text[:500]}"

    # ========================================================================
    # Device inventory
    # ========================================================================

    def test_device_serials(self, cli_runner, mock_host):
        """Device identity (serial) surfaces in output [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            f"{mock_host}:{MOCK_PORTS['iolink']}",
            "--port",
            str(MOCK_PORTS["iolink"]),
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        text = _combined_text(result, result.scan_log)
        assert "2024-ab-0117" in text
        assert "b-773411" in text

    def test_device_detail_flag(self, cli_runner, mock_host):
        """--device-detail prints the per-port status table [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            f"{mock_host}:{MOCK_PORTS['iolink']}",
            "--port",
            str(MOCK_PORTS["iolink"]),
            "--device-detail",
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        text = _combined_text(result, result.scan_log)
        assert "port 2:" in text, f"Empty port must appear in detail table: {text[:500]}"
        assert "port 4:" in text
        assert "(no device)" in text

    def test_port_counts(self, cli_runner, mock_host):
        """Port count and connected count [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            f"{mock_host}:{MOCK_PORTS['iolink']}",
            "--port",
            str(MOCK_PORTS["iolink"]),
            format="json",
            json_log=True,
            timeout=45,
        )
        assert result.success
        text = _combined_text(result, result.scan_log)
        assert "ports:         4" in text or "ports: 4" in text
        assert "connected:     2" in text or "connected: 2" in text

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
        export_file = out_dir / "iolink.json"
        assert export_file.exists()
        rec = _json.loads(export_file.read_text())[0]
        assert rec["protocol"].lower() in ("iolink", "io-link")
        assert rec["port"] == int(port)
        assert rec["success"] is True
        data = rec.get("data") or {}
        assert "probe" in data
        assert data["master_info"]["port_count"] == 4
        assert len(data["devices"]) == 2

    # ========================================================================
    # Error handling [Category C]
    # ========================================================================

    def test_refused_target_fails_cleanly(self, cli_runner):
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
            assert "refused" in text

    def test_wrong_shape_target(self, cli_runner, mock_host):
        """Live non-IO-Link JSON server fails without refused vocabulary [C]"""
        # mtconnect-agent (5001) is live HTTP but has no /iolinkmaster tree.
        result = cli_runner.run(
            self.protocol_name,
            f"{mock_host}:{MOCK_PORTS['mtconnect']}",
            "--port",
            str(MOCK_PORTS["mtconnect"]),
            format="json",
            timeout=45,
        )
        assert not result.success, (
            f"Non-IO-Link HTTP server must not report success: {result.stdout[:300]}"
        )

    def test_wrong_dialect_pinned(self, cli_runner, mock_host):
        """--flavor iotcore pinned against the rest mock fails cleanly [C]"""
        result = cli_runner.run(
            self.protocol_name,
            f"{mock_host}:{MOCK_PORTS['iolink_rest']}",
            "--port",
            str(MOCK_PORTS["iolink_rest"]),
            "--flavor",
            "iotcore",
            format="json",
            timeout=45,
        )
        assert not result.success
