"""Unit tests for the mc NXC-style connection class.

Drives proto_flow()/create_conn_obj() for real with the Layer-1 scanner
mocked at the read_identity boundary.
"""

import argparse
import socket
from unittest.mock import MagicMock

import pytest

from oida.protocols.mc.cli_runner import (
    _parse_device_count,
    mc as McConnection,
)
from oida.protocols.mc.scanner import McConnectError, McError

pytestmark = pytest.mark.core

IDENTITY = {"cpu_type": "Q06UDVCPU", "cpu_code": "0263"}


def _make_conn(**arg_overrides):
    inst = McConnection.__new__(McConnection)
    args_dict = {
        "confirm": False,
        "verbose": 0,
        "debug": False,
        "plc_type": "Q",
        "read_words": None,
        "read_bits": None,
        "remote_run": False,
        "remote_stop": False,
        "remote_pause": False,
        "remote_reset": False,
        "remote_latchclear": False,
        "remote_lock": False,
        "remote_unlock": False,
        "clear_mode": 0,
        "force_exec": False,
        "mc_password": "",
        "timeout": 5,
    }
    args_dict.update(arg_overrides)
    inst.args = argparse.Namespace(**args_dict)
    inst.protocol_name = "MC"
    inst.default_port = 5007
    inst.host = "127.0.0.1"
    inst.ip = "127.0.0.1"
    inst.scanner = None
    inst._mc_response_seen = False
    inst.logger = MagicMock()
    inst.results = {
        "host": "127.0.0.1",
        "ip": "127.0.0.1",
        "protocol": "MC",
        "port": None,
        "success": None,
        "error": None,
        "data": {},
    }
    return inst


class TestSpecParsing:
    def test_word_spec_minimal(self):
        assert _parse_device_count("D100", 10) == {"device": "D100", "count": 10}

    def test_word_spec_with_count(self):
        assert _parse_device_count("M0:6", 16) == {"device": "M0", "count": 6}

    def test_word_spec_hex_count(self):
        spec = _parse_device_count("D100:0x10", 10)
        assert spec == {"device": "D100", "count": 16}

    def test_word_spec_too_many_parts(self):
        with pytest.raises(ValueError, match="Bad device spec"):
            _parse_device_count("D100:10:20", 10)

    def test_word_spec_empty_device(self):
        with pytest.raises(ValueError, match="Bad device spec"):
            _parse_device_count(":10", 10)

    def test_word_spec_bad_count(self):
        with pytest.raises(ValueError, match="Bad device spec"):
            _parse_device_count("D100:ten", 10)

    def test_word_spec_zero_count(self):
        with pytest.raises(ValueError, match="Bad device spec"):
            _parse_device_count("D100:0", 10)


class TestDocumentGate:
    def test_identity_sets_gate(self):
        conn = _make_conn()
        conn.scanner = MagicMock()
        conn.scanner.read_identity.return_value = IDENTITY
        assert conn.create_conn_obj() is True
        assert conn._mc_response_seen is True
        assert conn.results["data"]["identity"] == IDENTITY

    def test_refused_is_connect_failure(self):
        conn = _make_conn()
        conn.scanner = MagicMock()
        e = McConnectError("MC connect to 127.0.0.1:5007 failed: [Errno 111] Connection refused")
        e.__cause__ = ConnectionRefusedError("[Errno 111] Connection refused")
        conn.scanner.read_identity.side_effect = e
        assert conn.create_conn_obj() is False
        assert conn.results["success"] is False
        assert "refused" in (conn.results["error"] or "")

    def test_timeout_is_connect_failure(self):
        conn = _make_conn()
        conn.scanner = MagicMock()
        e = McError("MC read_cputype failed: timed out")
        e.__cause__ = socket.timeout("timed out")
        conn.scanner.read_identity.side_effect = e
        assert conn.create_conn_obj() is False
        assert conn.results["success"] is False
        assert "timeout" in (conn.results["error"] or "")

    def test_reset_after_connect_is_protocol_failure(self):
        conn = _make_conn()
        conn.scanner = MagicMock()
        e = McError("MC read_cputype failed: [Errno 104] Connection reset by peer")
        e.__cause__ = ConnectionResetError(104, "Connection reset by peer")
        conn.scanner.read_identity.side_effect = e
        assert conn.create_conn_obj() is False
        assert conn.results["success"] is False
        error = conn.results["error"] or ""
        assert error.startswith("MC peer closed the session after connect")
        assert not error.startswith("connect")
        conn.logger.fail.assert_called_once()

    def test_reset_during_connect_stays_connect_failure(self):
        conn = _make_conn()
        conn.scanner = MagicMock()
        e = McConnectError("MC connect to 127.0.0.1:5007 failed: reset")
        e.__cause__ = ConnectionResetError(104, "Connection reset by peer")
        conn.scanner.read_identity.side_effect = e
        assert conn.create_conn_obj() is False
        assert (conn.results["error"] or "").startswith("connect")

    def test_wrong_shape_server_is_not_connect_failure(self):
        conn = _make_conn()
        conn.scanner = MagicMock()
        # pymcprotocol parse error: live peer, wrong protocol.
        e = McError("MC read_cputype failed: struct.error: unpack requires...")
        conn.scanner.read_identity.side_effect = e
        assert conn.create_conn_obj() is False
        assert conn.results["success"] is False
        assert "refused" not in (conn.results["error"] or "")

    def test_locked_port_counts_as_live_peer(self):
        conn = _make_conn()
        conn.scanner = MagicMock()
        conn.scanner.read_identity.side_effect = McError(
            "MC read_cputype failed: mc protocol error: error code 0xC201", end_code="0xC201"
        )
        assert conn.create_conn_obj() is True
        assert conn._mc_response_seen is True
        assert conn.results["success"] is not False
        assert conn.logger.security_finding.call_args[0][0] == "Remote password configured"

    def test_other_end_code_on_identity_is_not_locked_port(self):
        conn = _make_conn()
        conn.scanner = MagicMock()
        conn.scanner.read_identity.side_effect = McError(
            "MC read_cputype failed: mc protocol error: error code 0xC059", end_code="0xC059"
        )
        assert conn.create_conn_obj() is False
        assert conn.results["success"] is False
        conn.logger.security_finding.assert_not_called()

    def test_document_gate_blocks_false_positive(self):
        conn = _make_conn()
        conn._mc_response_seen = False
        conn._document_gate()
        assert conn.results["success"] is False
        assert conn.results["error"] == "No MC response received"


class TestProtoFlow:
    def _flow(self, scanner, **overrides):
        import oida.protocols.mc.cli_runner as runner_mod

        conn = _make_conn(**overrides)
        real = runner_mod.MCScanner
        runner_mod.MCScanner = lambda args_dict: scanner
        try:
            conn.proto_flow()
        finally:
            runner_mod.MCScanner = real
        conn.scanner = scanner
        return conn

    def test_full_flow(self):
        scanner = MagicMock()
        scanner.read_identity.return_value = IDENTITY
        conn = self._flow(scanner)
        assert conn.results["data"]["identity"]["cpu_type"] == "Q06UDVCPU"
        assert conn._mc_response_seen is True
        scanner.configure.assert_called_once_with("127.0.0.1", 5007, 5.0, "Q")

    def test_word_read_flow(self):
        scanner = MagicMock()
        scanner.read_identity.return_value = IDENTITY
        scanner.read_words.return_value = [4242, -7, 1102]
        conn = self._flow(scanner, read_words="D100:3")
        reads = conn.results["data"]["word_reads"]
        assert reads[0]["words"] == [4242, -7, 1102]
        assert reads[0]["device"] == "D100"
        scanner.read_words.assert_called_once_with("D100", 3)

    def test_bit_read_flow(self):
        scanner = MagicMock()
        scanner.read_identity.return_value = IDENTITY
        scanner.read_bits.return_value = [True, False, False]
        conn = self._flow(scanner, read_bits="M0:3")
        assert conn.results["data"]["bit_reads"][0]["bits"] == [True, False, False]

    def test_read_error_recorded_per_read(self):
        scanner = MagicMock()
        scanner.read_identity.return_value = IDENTITY
        e = McError("MC batch word read D100 failed: unsupported device")
        scanner.read_words.side_effect = e
        conn = self._flow(scanner, read_words="D100:3")
        assert conn.results["data"]["word_reads"][0].get("error")
        assert conn._mc_response_seen is True

    @pytest.mark.parametrize(
        "kw,meth", [({"read_words": "ZZ999:5"}, "read_words"), ({"read_bits": "M0:3"}, "read_bits")]
    )
    def test_errored_read_stamps_failure(self, kw, meth):
        scanner = MagicMock()
        scanner.read_identity.return_value = IDENTITY
        getattr(scanner, meth).side_effect = McError("MC read failed: unsupported device")
        conn = self._flow(scanner, **kw)
        assert conn.results["success"] is False
        assert "unsupported device" in conn.results["error"]

    def test_good_read_not_stamped_failed(self):
        scanner = MagicMock()
        scanner.read_identity.return_value = IDENTITY
        scanner.read_words.return_value = [1, 2]
        conn = self._flow(scanner, read_words="D100:2")
        assert conn.results["success"] is not False
        assert not conn.results["error"]

    def test_security_findings(self):
        scanner = MagicMock()
        scanner.read_identity.return_value = IDENTITY
        conn = self._flow(scanner)
        assert conn.logger.security_finding.call_count == 2
        titles = [c.args[0] for c in conn.logger.security_finding.call_args_list]
        assert "No authentication" in titles
        assert "No encryption" in titles

    def test_bad_spec_fails_before_network(self):
        scanner = MagicMock()
        conn = self._flow(scanner, read_words="D100:10:20")
        assert conn.results["success"] is False
        assert "Bad device spec" in (conn.results["error"] or "")
        scanner.configure.assert_not_called()

    def test_connect_failure_stops_flow(self):
        e = McConnectError("MC connect to 127.0.0.1:5007 failed: [Errno 111] Connection refused")
        e.__cause__ = ConnectionRefusedError("[Errno 111] Connection refused")
        scanner = MagicMock()
        scanner.read_identity.side_effect = e
        conn = self._flow(scanner)
        assert conn.results["success"] is False


class TestRemoteOps:
    def _gated_conn(self, scanner, **overrides):
        conn = _make_conn(**overrides)
        conn.scanner = scanner
        conn._mc_response_seen = True
        conn.require_confirm = MagicMock(return_value=True)
        return conn

    def test_remote_ops_require_confirm(self):
        scanner = MagicMock()
        conn = self._gated_conn(scanner, remote_stop=True)
        conn._execute_remote_ops()
        conn.require_confirm.assert_called_once()
        assert conn.require_confirm.call_args[0][0] == "remote operation(s) --remote-stop"

    def test_remote_ops_refused_confirm(self):
        scanner = MagicMock()
        conn = self._gated_conn(scanner, remote_stop=True)
        conn.require_confirm = MagicMock(return_value=False)
        assert conn._execute_remote_ops() is False
        scanner.remote_stop.assert_not_called()

    def test_remote_run_passes_clear_mode_and_force(self):
        scanner = MagicMock()
        conn = self._gated_conn(scanner, remote_run=True, clear_mode=2, force_exec=True)
        assert conn._execute_remote_ops() is True
        scanner.remote_run.assert_called_once_with(2, True)
        ops = conn.results["data"]["remote_ops"]
        assert ops[0]["operation"] == "run"
        assert "result" in ops[0]

    def test_remote_lock_passes_password(self):
        scanner = MagicMock()
        conn = self._gated_conn(scanner, remote_lock=True, mc_password="1234")
        assert conn._execute_remote_ops() is True
        scanner.remote_lock.assert_called_once_with("1234", False)

    def test_remote_op_error_recorded_not_fatal(self):
        scanner = MagicMock()
        scanner.remote_stop.side_effect = McError("remote_stop failed: unsupported")
        conn = self._gated_conn(scanner, remote_stop=True)
        assert conn._execute_remote_ops() is True
        assert conn.results["data"]["remote_ops"][0].get("error")

    def test_rejected_remote_op_records_end_code_and_continues(self):
        scanner = MagicMock()
        scanner.remote_stop.side_effect = McError(
            "MC remote_stop failed: mc protocol error: error code 0x4013", end_code="0x4013"
        )
        conn = self._gated_conn(scanner, remote_stop=True, remote_run=True)
        assert conn._execute_remote_ops() is True
        ops = {op["operation"]: op for op in conn.results["data"]["remote_ops"]}
        assert ops["stop"]["end_code"] == "0x4013"
        assert "result" in ops["run"] and "error" not in ops["run"]

    def test_remote_password_rejection_is_security_finding(self):
        scanner = MagicMock()
        scanner.remote_unlock.side_effect = McError(
            "MC remote_unlock failed: mc protocol error: error code 0xC810", end_code="0xC810"
        )
        conn = self._gated_conn(scanner, remote_unlock=True)
        conn._execute_remote_ops()
        args, kwargs = conn.logger.security_finding.call_args
        assert args[0] == "Remote password configured"
        assert "0xC810" in kwargs["detail"]

    def test_remote_locked_port_is_security_finding(self):
        scanner = MagicMock()
        scanner.remote_run.side_effect = McError(
            "MC remote_run failed: mc protocol error: error code 0xC201", end_code="0xC201"
        )
        conn = self._gated_conn(scanner, remote_run=True)
        conn._execute_remote_ops()
        assert conn.logger.security_finding.call_args[0][0] == "Remote password configured"

    def test_plain_op_error_is_not_password_finding(self):
        scanner = MagicMock()
        scanner.remote_stop.side_effect = McError("remote_stop failed: unsupported")
        conn = self._gated_conn(scanner, remote_stop=True)
        conn._execute_remote_ops()
        conn.logger.security_finding.assert_not_called()

    def test_no_remote_ops_requested(self):
        scanner = MagicMock()
        conn = self._gated_conn(scanner)
        assert conn._execute_remote_ops() is True
        conn.require_confirm.assert_not_called()
        assert "remote_ops" not in conn.results["data"]


class TestCleanup:
    def test_cleanup_closes_scanner(self):
        conn = _make_conn()
        conn.scanner = MagicMock()
        conn.cleanup()
        conn.scanner.disconnect.assert_called_once_with(None)

    def test_cleanup_without_scanner(self):
        conn = _make_conn()
        conn.scanner = None
        conn.cleanup()
        assert conn.scanner is None
