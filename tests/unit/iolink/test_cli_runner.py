"""Unit tests for the iolink NXC-style connection class.

Drives proto_flow()/create_conn_obj() for real with the Layer-1 scanner
mocked at the probe boundary.
"""

import argparse
from unittest.mock import MagicMock

import pytest

from oida.protocols.iolink.cli_runner import iolink as IOLinkConnection

pytestmark = pytest.mark.core

PROBE_DOC = {
    "flavor": "iotcore",
    "port_count": 4,
    "connected": 2,
    "ports": [
        {
            "port": 1,
            "connected": True,
            "status": 5,
            "device": {
                "vendorid": 260,
                "productname": "VVB001 distance sensor",
                "serialnumber": "2024-AB-0117",
                "pdin": 1234,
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
        "flavor": "auto",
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
        conn.scanner.probe.side_effect = ValueError(
            "IO-Link master at http://127.0.0.1:8083 returned a non-numeric port count: 'x'"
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
        assert conn.results["data"]["master_info"]["dialect"] == "iotcore"
        assert conn.results["data"]["master_info"]["port_count"] == 4
        devices = conn.results["data"]["devices"]
        assert len(devices) == 1
        assert devices[0]["product"] == "VVB001 distance sensor"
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
