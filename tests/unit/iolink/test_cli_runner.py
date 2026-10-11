"""Unit tests for the iolink NXC-style connection class.

Drives proto_flow()/create_conn_obj() for real with the Layer-1 scanner
mocked at the probe boundary.
"""

import argparse
from unittest.mock import MagicMock

import pytest

from oida.protocols.iolink.cli_runner import iolink as IOLinkConnection
from oida.protocols.iolink.scanner import IOLinkError

pytestmark = pytest.mark.core

PROBE_DOC = {
    "dialect": "iotcore",
    "master": {"vendor": "ifm electronic gmbh", "productcode": "AL1331"},
    "port_count": 4,
    "connected": 2,
    "ports": [
        {
            "port": 1,
            "connected": True,
            "status": 2,
            "device": {
                "vendorid": 310,
                "deviceid": 1342,
                "productname": "VVB001",
                "serial": "000008512993",
                "pdin": "03C9",
            },
        },
        {"port": 2, "connected": False, "status": 0},
    ],
}


def _make_conn(**arg_overrides):
    inst = IOLinkConnection.__new__(IOLinkConnection)
    args_dict = {
        "confirm": False,
        "verbose": 0,
        "debug": False,
        "device_detail": False,
        "timeout": 5,
    }
    args_dict.update(arg_overrides)
    inst.args = argparse.Namespace(**args_dict)
    inst.protocol_name = "IO-LINK"
    inst.default_port = 80
    inst.host = "127.0.0.1"
    inst.ip = "127.0.0.1"
    inst.scanner = None
    inst.logger = MagicMock()
    inst.results = {
        "host": "127.0.0.1",
        "ip": "127.0.0.1",
        "protocol": "IO-LINK",
        "port": None,
        "success": None,
        "error": None,
        "data": {},
    }
    return inst


class TestDocumentGate:
    def test_probe_success_sets_gate(self):
        conn = _make_conn()
        conn.scanner = MagicMock()
        conn.scanner.probe.return_value = PROBE_DOC
        assert conn.create_conn_obj() is True
        assert conn._iolink_document_seen is True
        assert conn.results["data"]["probe"] == PROBE_DOC

    def test_transport_failure_is_connect_failure(self):
        import requests

        conn = _make_conn()
        conn.scanner = MagicMock()
        conn.scanner.probe.side_effect = requests.exceptions.ConnectionError(
            "HTTPConnectionPool: Max retries exceeded ... Connection refused"
        )
        assert conn.create_conn_obj() is False
        assert conn.results["success"] is False
        assert "refused" in (conn.results["error"] or "")

    def test_wrong_shape_server_is_not_connect_failure(self):
        conn = _make_conn()
        conn.scanner = MagicMock()
        conn.scanner.probe.side_effect = IOLinkError(
            "http://127.0.0.1:8083 is not an ifm IoT Core endpoint (HTTP 200, non-JSON answer)"
        )
        assert conn.create_conn_obj() is False
        assert conn.results["success"] is False
        assert "refused" not in (conn.results["error"] or "")

    def test_document_gate_blocks_false_positive(self):
        conn = _make_conn()
        conn._iolink_document_seen = False
        conn._document_gate()
        assert conn.results["success"] is False
        assert conn.results["error"] == "No IO-Link master document received"


class TestProtoFlow:
    def _flow(self, scanner, **overrides):
        import oida.protocols.iolink.cli_runner as runner_mod

        conn = _make_conn(**overrides)
        real = runner_mod.IOLinkScanner
        runner_mod.IOLinkScanner = lambda args_dict: scanner
        try:
            conn.proto_flow()
        finally:
            runner_mod.IOLinkScanner = real
        conn.scanner = scanner
        return conn

    def test_full_flow(self):
        scanner = MagicMock()
        scanner.probe.return_value = PROBE_DOC
        conn = self._flow(scanner)
        info = conn.results["data"]["master_info"]
        assert info["dialect"] == "iotcore"
        assert info["productcode"] == "AL1331"
        assert info["port_count"] == 4
        devices = conn.results["data"]["devices"]
        assert devices == [
            {
                "port": 1,
                "vendorid": 310,
                "deviceid": 1342,
                "product": "VVB001",
                "serial": "000008512993",
                "pdin": "03C9",
            }
        ]
        assert conn._iolink_document_seen is True

    def test_security_findings(self):
        scanner = MagicMock()
        scanner.probe.return_value = PROBE_DOC
        conn = self._flow(scanner)
        assert conn.logger.security_finding.call_count == 2
        titles = [c.args[0] for c in conn.logger.security_finding.call_args_list]
        assert "No authentication" in titles
        assert "No encryption" in titles

    def test_probe_failure_stops_flow(self):
        import requests

        scanner = MagicMock()
        scanner.probe.side_effect = requests.exceptions.ConnectionError("refused")
        conn = self._flow(scanner)
        assert conn.results["success"] is False


class TestRealScannerFlow:
    """proto_flow with the real IOLinkScanner; only requests.post is faked.

    Envelope shapes follow the ifm AL1331 manual (80284124/03) p.36-37.
    """

    def _run(self, monkeypatch, post):
        import requests

        monkeypatch.setattr(requests, "post", post)
        conn = _make_conn(port=80)
        conn.proto_flow()
        return conn

    def test_documented_master_succeeds(self, monkeypatch):
        from tests.unit.iolink.test_scanner import FakeIoTCore

        conn = self._run(monkeypatch, FakeIoTCore().post)
        assert conn.results["success"] is not False
        assert conn._iolink_document_seen is True
        assert [d["port"] for d in conn.results["data"]["devices"]] == [1, 3]
        assert conn.results["data"]["devices"][1]["serial"] == "000174210147"

    def test_non_iotcore_http_server_fails_cleanly(self, monkeypatch):
        # A web server that answers POST / with an HTML page: no IoT Core
        # envelope -> success False, no findings, no inventory.
        from tests.unit.iolink.test_scanner import FakeResponse

        conn = self._run(monkeypatch, lambda *a, **k: FakeResponse("<html>hi</html>", 200))
        assert conn.results["success"] is False
        assert "not an ifm IoT Core endpoint" in conn.results["error"]
        assert "refused" not in conn.results["error"]
        conn.logger.security_finding.assert_not_called()
        assert "devices" not in conn.results["data"]
        assert "probe" not in conn.results["data"]

    def test_json_api_without_envelope_fails_cleanly(self, monkeypatch):
        from tests.unit.iolink.test_scanner import FakeResponse

        conn = self._run(monkeypatch, lambda *a, **k: FakeResponse({"value": 4}, 200))
        assert conn.results["success"] is False
        conn.logger.security_finding.assert_not_called()
        assert "devices" not in conn.results["data"]

    def test_unreachable_master_fails_cleanly(self, monkeypatch):
        import requests

        def refused(*a, **k):
            raise requests.exceptions.ConnectionError(
                "HTTPConnectionPool: Max retries exceeded ... Connection refused"
            )

        conn = self._run(monkeypatch, refused)
        assert conn.results["success"] is False
        assert "refused" in (conn.results["error"] or "")
        conn.logger.security_finding.assert_not_called()
        assert "devices" not in conn.results["data"]


class TestCleanup:
    def test_cleanup_disconnects_scanner(self):
        conn = _make_conn()
        conn.scanner = MagicMock()
        conn.cleanup()
        conn.scanner.disconnect.assert_called_once()

    def test_cleanup_without_scanner(self):
        conn = _make_conn()
        conn.scanner = None
        conn.cleanup()
        assert conn.scanner is None
