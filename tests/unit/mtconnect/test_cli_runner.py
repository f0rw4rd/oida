"""Unit tests for the mtconnect NXC-style connection class.

Drives proto_flow() for real with the Layer-1 scanner mocked at its I/O
boundary (probe/current/sample/assets document fetches), plus the
false-positive gate and the connect-failure vocabulary paths.
"""

import argparse
from unittest.mock import MagicMock

import pytest

from oida.protocols.mtconnect.cli_runner import mtconnect as MTConnectConnection

pytestmark = pytest.mark.core

PROBE_DOC = {
    "device_count": 1,
    "devices": [
        {
            "name": "Big Mill 3-axis",
            "uuid": "000-001",
            "component_count": 3,
            "components": [],
        }
    ],
}


def _make_conn(**arg_overrides):
    """Build an mtconnect instance WITHOUT running proto_flow()."""
    inst = MTConnectConnection.__new__(MTConnectConnection)

    args_dict = {
        "confirm": False,
        "verbose": 0,
        "debug": False,
        "tls": False,
        "current": False,
        "sample": False,
        "assets": False,
        "count": 100,
        "timeout": 5,
    }
    args_dict.update(arg_overrides)
    inst.args = argparse.Namespace(**args_dict)

    inst.protocol_name = "MTConnect"
    inst.default_port = 5000
    inst.host = "127.0.0.1"
    inst.ip = "127.0.0.1"
    inst.scanner = None
    inst.logger = MagicMock()
    inst.results = {
        "host": "127.0.0.1",
        "ip": "127.0.0.1",
        "protocol": "MTConnect",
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
        assert conn._mtc_document_seen is True
        assert conn.results["success"] is None  # stamped True by run()
        assert conn.results["data"]["probe"] == PROBE_DOC

    def test_transport_failure_is_connect_failure(self):
        import requests

        conn = _make_conn()
        conn.scanner = MagicMock()
        conn.scanner.probe.side_effect = requests.exceptions.ConnectionError(
            "HTTPConnectionPool(host='127.0.0.1', port=45672): "
            "Max retries exceeded ... Connection refused"
        )
        assert conn.create_conn_obj() is False
        assert conn.results["success"] is False
        assert "refused" in (conn.results["error"] or "")

    def test_wrong_protocol_server_is_not_connect_failure(self):
        # A live HTTP server returning 404/garbage is a protocol mismatch,
        # not a transport failure - the vocabulary must not say refused.
        conn = _make_conn()
        conn.scanner = MagicMock()
        conn.scanner.probe.side_effect = ValueError(
            "MTConnect agent at http://127.0.0.1:80 returned unparseable XML"
        )
        assert conn.create_conn_obj() is False
        assert conn.results["success"] is False
        assert "refused" not in (conn.results["error"] or "")
        assert "unparseable" in (conn.results["error"] or "")

    def test_document_gate_blocks_false_positive(self):
        conn = _make_conn()
        conn._mtc_document_seen = False
        conn._document_gate()
        assert conn.results["success"] is False
        assert conn.results["error"] == "No MTConnect document received"


class TestProtoFlowDispatch:
    def _flow(self, scanner, **overrides):
        import oida.protocols.mtconnect.cli_runner as runner_mod

        conn = _make_conn(**overrides)
        real_scanner_cls = runner_mod.MTConnectScanner
        # proto_flow constructs the Layer-1 scanner; substitute the mock at
        # the constructor boundary (same pattern as the can runner tests).
        runner_mod.MTConnectScanner = lambda args_dict: scanner
        try:
            conn.proto_flow()
        finally:
            runner_mod.MTConnectScanner = real_scanner_cls
        conn.scanner = scanner
        return conn

    def test_full_flow_all_documents(self):
        scanner = MagicMock()
        scanner.probe.return_value = PROBE_DOC
        scanner.current.return_value = {
            "observations": [{"type": "AVAILABILITY", "value": "AVAILABLE"}],
            "root": None,
            "observation_count": 1,
        }
        scanner.sample.return_value = {"observations": [], "root": None, "observation_count": 0}
        scanner.assets.return_value = {"asset_count": 2, "assets": []}
        scanner.stream_header.return_value = {}
        scanner.production_summary.return_value = {}

        conn = self._flow(
            scanner,
            current=True,
            sample=True,
            assets=True,
        )
        assert conn.results["data"]["probe"] == PROBE_DOC
        assert "current" in conn.results["data"]
        assert "sample" in conn.results["data"]
        assert conn.results["data"]["assets"]["asset_count"] == 2
        # Gate open: document was seen
        assert conn._mtc_document_seen is True
        assert conn.results["success"] is None  # run() maps None -> True

    def test_probe_failure_stops_flow(self):
        import requests

        scanner = MagicMock()
        scanner.probe.side_effect = requests.exceptions.ConnectionError("refused")
        conn = self._flow(scanner)
        assert conn.results["success"] is False
        # Feature fetches never ran
        scanner.current.assert_not_called()
        scanner.sample.assert_not_called()

    def test_security_findings_emitted_without_tls(self):
        scanner = MagicMock()
        scanner.probe.return_value = PROBE_DOC
        conn = self._flow(scanner)
        assert conn.logger.security_finding.call_count == 2

    def test_tls_suppresses_plaintext_finding(self):
        scanner = MagicMock()
        scanner.probe.return_value = PROBE_DOC
        conn = self._flow(scanner, tls=True)
        titles = [c.args[0] for c in conn.logger.security_finding.call_args_list]
        assert "No encryption" not in titles
        assert "No authentication" in titles


class TestPortSentinel:
    def test_default_port_used_when_unset(self):
        conn = _make_conn()
        conn.args.port = None
        assert conn._eff_port() == 5000

    def test_explicit_port(self):
        conn = _make_conn()
        conn.args.port = 5001
        assert conn._eff_port() == 5001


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
        assert conn.scanner is None  # must not raise and must not fabricate one
