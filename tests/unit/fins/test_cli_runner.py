"""Unit tests for the fins NXC-style connection class.

Drives proto_flow()/create_conn_obj() for real with the Layer-1 scanner
mocked at the connect/controller_data boundary.
"""

import argparse
from unittest.mock import MagicMock

import pytest

from oida.protocols.fins.cli_runner import (
    _parse_bit_spec,
    _parse_word_spec,
    fins as FinsConnection,
)

pytestmark = pytest.mark.core

CPU_DOC = {"model": "CJ2M-CPU31", "version": "04.10"}
STATUS_DOC = {
    "status": "run",
    "mode": "RUN",
    "fatal_error_data": 0,
    "non_fatal_error_data": 0,
}


def _make_conn(**arg_overrides):
    inst = FinsConnection.__new__(FinsConnection)
    args_dict = {
        "confirm": False,
        "verbose": 0,
        "debug": False,
        "transport": "udp",
        "read_words": None,
        "read_bits": None,
        "timeout": 5,
    }
    args_dict.update(arg_overrides)
    inst.args = argparse.Namespace(**args_dict)
    inst.protocol_name = "FINS"
    inst.default_port = 9600
    inst.host = "127.0.0.1"
    inst.ip = "127.0.0.1"
    inst.scanner = None
    inst.logger = MagicMock()
    inst.results = {
        "host": "127.0.0.1",
        "ip": "127.0.0.1",
        "protocol": "FINS",
        "port": None,
        "success": None,
        "error": None,
        "data": {},
    }
    return inst


class TestSpecParsing:
    def test_word_spec_minimal(self):
        spec = _parse_word_spec("DM:100")
        assert spec == {"area": "DM", "code": 0x82, "address": 100, "count": 10}

    def test_word_spec_full(self):
        spec = _parse_word_spec("CIO:0x10:20")
        assert spec["area"] == "CIO"
        assert spec["code"] == 0xB0
        assert spec["address"] == 16
        assert spec["count"] == 20

    def test_word_spec_bad_area(self):
        with pytest.raises(ValueError, match="Unknown FINS memory area"):
            _parse_word_spec("ZZ:100")

    def test_word_spec_out_of_range(self):
        with pytest.raises(ValueError, match="outside DM range"):
            _parse_word_spec("DM:40000")

    def test_word_spec_bad_shape(self):
        with pytest.raises(ValueError, match="Bad --read-words spec"):
            _parse_word_spec("DM")

    def test_bit_spec(self):
        spec = _parse_bit_spec("CIO:0:2:8")
        assert spec == {
            "area": "CIO",
            "code": 0x30,
            "address": 0,
            "bit": 2,
            "count": 8,
        }

    def test_bit_spec_bad_bit(self):
        with pytest.raises(ValueError, match="BIT must be 0..15"):
            _parse_bit_spec("CIO:0:16")

    def test_bit_spec_em_rejected(self):
        with pytest.raises(ValueError, match="no bit-access code"):
            _parse_bit_spec("EM:0:0")


class TestDocumentGate:
    def test_controller_data_sets_gate(self):
        conn = _make_conn()
        conn.scanner = MagicMock()
        conn.scanner.connect.return_value = object()
        conn.scanner.controller_data.return_value = CPU_DOC
        assert conn.create_conn_obj() is True
        assert conn._fins_response_seen is True
        assert conn.results["data"]["cpu"] == CPU_DOC

    def test_udp_timeout_is_connect_failure(self):
        from oida.protocols.fins.scanner import FinsTimeoutError

        conn = _make_conn()
        conn.scanner = MagicMock()
        conn.scanner.controller_data.side_effect = FinsTimeoutError(
            "no FINS answer from 127.0.0.1:9611/udp within 5s"
        )
        assert conn.create_conn_obj() is False
        assert conn.results["success"] is False
        assert "timeout" in (conn.results["error"] or "")

    def test_tcp_refused_is_connect_failure(self):
        conn = _make_conn()
        conn.scanner = MagicMock()
        conn.scanner.connect.side_effect = ConnectionRefusedError("[Errno 111] Connection refused")
        assert conn.create_conn_obj() is False
        assert conn.results["success"] is False
        assert "refused" in (conn.results["error"] or "")

    def test_wrong_shape_server_is_not_connect_failure(self):
        from oida.protocols.fins.scanner import FinsFramingError

        conn = _make_conn()
        conn.scanner = MagicMock()
        conn.scanner.controller_data.side_effect = FinsFramingError(
            "FINS/TCP magic mismatch: b'HTTP' - the peer is not speaking FINS/TCP framing"
        )
        assert conn.create_conn_obj() is False
        assert conn.results["success"] is False
        assert "refused" not in (conn.results["error"] or "")

    def test_document_gate_blocks_false_positive(self):
        conn = _make_conn()
        conn._fins_response_seen = False
        conn._document_gate()
        assert conn.results["success"] is False
        assert conn.results["error"] == "No FINS response received"


class TestProtoFlow:
    def _flow(self, scanner, **overrides):
        import oida.protocols.fins.cli_runner as runner_mod

        conn = _make_conn(**overrides)
        real = runner_mod.FINSScanner
        runner_mod.FINSScanner = lambda args_dict: scanner
        try:
            conn.proto_flow()
        finally:
            runner_mod.FINSScanner = real
        conn.scanner = scanner
        return conn

    def test_full_flow(self):
        scanner = MagicMock()
        scanner.connect.return_value = object()
        scanner.controller_data.return_value = CPU_DOC
        scanner.controller_status.return_value = STATUS_DOC
        conn = self._flow(scanner)
        assert conn.results["data"]["cpu"]["model"] == "CJ2M-CPU31"
        assert conn.results["data"]["status"]["mode"] == "RUN"
        assert conn._fins_response_seen is True

    def test_word_read_flow(self):
        scanner = MagicMock()
        scanner.connect.return_value = object()
        scanner.controller_data.return_value = CPU_DOC
        scanner.controller_status.return_value = STATUS_DOC
        scanner.read_words.return_value = [10, 20, 30]
        conn = self._flow(scanner, read_words="DM:100:3")
        reads = conn.results["data"]["word_reads"]
        assert reads[0]["words"] == [10, 20, 30]
        assert reads[0]["area"] == "DM"

    def test_word_read_error_stamps_failure(self):
        from oida.protocols.fins.scanner import FinsEndCodeError

        scanner = MagicMock()
        scanner.connect.return_value = object()
        scanner.controller_data.return_value = CPU_DOC
        scanner.controller_status.return_value = STATUS_DOC
        scanner.read_words.side_effect = FinsEndCodeError.__new__(FinsEndCodeError)
        scanner.read_words.side_effect.args = ("FINS end code 0x1103: address range error",)
        conn = self._flow(scanner, read_words="DM:100:3")
        # The error is recorded per read, and the requested read failed so the
        # scan is stamped failed (run() would otherwise map None -> True).
        assert conn.results["data"]["word_reads"][0].get("error")
        assert conn._fins_response_seen is True
        assert conn.results["success"] is False
        assert "address range error" in conn.results["error"]

    def test_bit_read_error_stamps_failure(self):
        from oida.protocols.fins.scanner import FinsError

        scanner = MagicMock()
        scanner.connect.return_value = object()
        scanner.controller_data.return_value = CPU_DOC
        scanner.controller_status.return_value = STATUS_DOC
        scanner.read_bits.side_effect = FinsError("FINS end code 0x1103: address range")
        conn = self._flow(scanner, read_bits="CIO:0:2:8")
        assert conn.results["success"] is False
        assert "address range" in conn.results["error"]

    def test_good_read_not_stamped_failed(self):
        scanner = MagicMock()
        scanner.connect.return_value = object()
        scanner.controller_data.return_value = CPU_DOC
        scanner.controller_status.return_value = STATUS_DOC
        scanner.read_words.return_value = [0, 0]
        conn = self._flow(scanner, read_words="DM:100:2")
        assert conn.results["success"] is not False

    def test_security_findings(self):
        scanner = MagicMock()
        scanner.connect.return_value = object()
        scanner.controller_data.return_value = CPU_DOC
        scanner.controller_status.return_value = STATUS_DOC
        conn = self._flow(scanner)
        assert conn.logger.security_finding.call_count == 2
        titles = [c.args[0] for c in conn.logger.security_finding.call_args_list]
        assert "No authentication" in titles
        assert "No encryption (UDP)" in titles

    def test_tcp_security_finding_variants(self):
        scanner = MagicMock()
        scanner.connect.return_value = object()
        scanner.controller_data.return_value = CPU_DOC
        scanner.controller_status.return_value = STATUS_DOC
        conn = self._flow(scanner, transport="tcp")
        titles = [c.args[0] for c in conn.logger.security_finding.call_args_list]
        assert "No encryption (TCP)" in titles

    def test_connect_failure_stops_flow(self):
        from oida.protocols.fins.scanner import FinsTimeoutError

        scanner = MagicMock()
        scanner.connect.return_value = object()
        scanner.controller_data.side_effect = FinsTimeoutError("silent")
        conn = self._flow(scanner)
        assert conn.results["success"] is False

    def test_bad_spec_fails_before_network(self):
        scanner = MagicMock()
        conn = self._flow(scanner, read_words="NONSENSE")
        assert conn.results["success"] is False
        assert "read-words" in (conn.results["error"] or "")
        scanner.connect.assert_not_called()


class TestCleanup:
    def test_cleanup_closes_scanner(self):
        conn = _make_conn()
        conn.scanner = MagicMock()
        conn.cleanup()
        conn.scanner.close.assert_called_once()

    def test_cleanup_without_scanner(self):
        conn = _make_conn()
        conn.scanner = None
        conn.cleanup()
        assert conn.scanner is None
