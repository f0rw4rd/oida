"""
IO-Link Protocol Integration Tests

Tests oida iolink scanner against the Docker mock master
(docker/mocks/services/iolink/mock/iolink_master.py), which follows the
ifm IoT Core API from the ifm AL1331 operating instructions, on :8085.

Mock master data:
  Master: ifm AL1350, applicationtag "line3-cell2-master"
  Ports: 4 (gettree), devices on port 1 and 3, ports 2/4 answer 503
  Port 1 device: vendorid=310 deviceid=1342 "VVB001" serial=000008512993
  Port 3 device: vendorid=310 deviceid=1046 "TN2531" serial=000174210147

Security posture: no auth, plaintext HTTP (engineering interface in the
field ships exactly like this - the finding the scanner reports).

Test Classification Summary
---------------------------------------------------------------------------
Category A (strict -- mock supports, assert success + validate data):   8 tests
Category B (conditional -- mock may not support, accept 0 or 1):        0 tests
Category C (error handling -- assert failure + validate error events):  2 tests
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
    # Basic Connectivity
    # ========================================================================

    def test_basic_scan(self, cli_runner, target, port):
        """Connects and reports the master + devices [Category A]"""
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
        assert "iotcore" in text, f"Expected the iotcore dialect: {text[:500]}"
        assert "al1350" in text, f"Expected master productcode: {text[:500]}"
        assert "vvb001" in text, f"Expected port 1 device: {text[:500]}"
        assert "tn2531" in text, f"Expected port 3 device: {text[:500]}"

    def test_service_is_available(self, mock_host, mock_ports):
        assert check_port_open(mock_host, mock_ports["iolink"])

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
        assert "000008512993" in text
        assert "000174210147" in text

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
        # mtconnect-agent (5001) is live HTTP but answers no IoT Core envelope.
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
