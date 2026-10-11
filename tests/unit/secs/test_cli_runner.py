"""Unit tests for the secs NXC-style connection class.

Drives proto_flow()/create_conn_obj() for real with the Layer-1 scanner
mocked at the equipment_status boundary.
"""

import argparse
import socket
from unittest.mock import MagicMock

import pytest

from oida.protocols.secs.cli_runner import (
    _parse_id_list,
    _parse_params,
    secs as SecsConnection,
)
from oida.protocols.secs.scanner import (
    SecsError,
    SecsLinkError,
    SecsTimeoutError,
)

pytestmark = pytest.mark.core

STATUS = {
    "communication_state": "COMMUNICATING",
    "are_you_there": ["ETCH-200", "4.2.1"],
    "mdln": "ETCH-200",
    "softrev": "4.2.1",
}


def _make_conn(**arg_overrides):
    inst = SecsConnection.__new__(SecsConnection)
    args_dict = {
        "confirm": False,
        "verbose": 0,
        "debug": False,
        "port": None,
        "timeout": 5,
        "device_id": 0,
        "read_svs": None,
        "read_ecs": None,
        "skip_survey": False,
        "remote_command": None,
        "rcmd_param": [],
    }
    args_dict.update(arg_overrides)
    inst.args = argparse.Namespace(**args_dict)
    inst.protocol_name = "SECS/GEM"
    inst.default_port = 5000
    inst.host = "127.0.0.1"
    inst.ip = "127.0.0.1"
    inst.scanner = None
    inst._secs_response_seen = False
    inst.logger = MagicMock()
    inst.results = {
        "host": "127.0.0.1",
        "ip": "127.0.0.1",
        "protocol": "SECS/GEM",
        "port": None,
        "success": None,
        "error": None,
        "data": {},
    }
    return inst


class TestSpecParsing:
    def test_id_list_single(self):
        assert _parse_id_list("7001") == [7001]

    def test_id_list_commas_and_spaces(self):
        assert _parse_id_list("7001, 7002,7003") == [7001, 7002, 7003]

    def test_id_list_hex(self):
        assert _parse_id_list("0x1B57") == [0x1B57]

    def test_id_list_bad_id(self):
        with pytest.raises(ValueError, match="Bad id"):
            _parse_id_list("7001,seven")

    def test_id_list_empty(self):
        with pytest.raises(ValueError, match="Empty id list"):
            _parse_id_list(" , ")

    def test_params_pairs(self):
        assert _parse_params(["A=1", "B=two"]) == [("A", "1"), ("B", "two")]

    def test_params_missing_equals(self):
        with pytest.raises(ValueError, match="NAME=VALUE"):
            _parse_params(["A1"])

    def test_params_empty(self):
        assert _parse_params([]) == []
        assert _parse_params(None) == []


class TestDocumentGate:
    def test_status_sets_gate(self):
        conn = _make_conn()
        conn.scanner = MagicMock()
        conn.scanner.equipment_status.return_value = STATUS
        assert conn.create_conn_obj() is True
        assert conn._secs_response_seen is True
        assert conn.results["data"]["status"] == STATUS

    def test_refused_is_connect_failure(self):
        conn = _make_conn()
        conn.scanner = MagicMock()
        e = SecsError("HSMS link failed: [Errno 111] Connection refused")
        e.__cause__ = ConnectionRefusedError("[Errno 111] Connection refused")
        conn.scanner.equipment_status.side_effect = e
        assert conn.create_conn_obj() is False
        assert conn.results["success"] is False
        assert "refused" in (conn.results["error"] or "")

    def test_timeout_is_connect_failure(self):
        conn = _make_conn()
        conn.scanner = MagicMock()
        e = SecsTimeoutError("HSMS select timed out")
        conn.scanner.equipment_status.side_effect = e
        assert conn.create_conn_obj() is False
        assert conn.results["success"] is False
        assert "timeout" in (conn.results["error"] or "")

    def test_link_error_with_oserror_cause_classifies(self):
        conn = _make_conn()
        e = SecsLinkError("link not established")
        e.__cause__ = ConnectionRefusedError("[Errno 111] Connection refused")
        conn._classify_secs_error(e)
        assert conn.results["success"] is False
        assert "refused" in (conn.results["error"] or "")

    def test_link_error_without_oserror_cause_is_timeout(self):
        conn = _make_conn()
        conn._classify_secs_error(SecsLinkError("state=NOT_CONNECTED"))
        assert conn.results["success"] is False
        assert "timeout" in (conn.results["error"] or "")

    def test_socket_timeout_cause_is_timeout(self):
        conn = _make_conn()
        e = SecsError("secs read failed")
        e.__cause__ = socket.timeout("timed out")
        conn._classify_secs_error(e)
        assert "timeout" in (conn.results["error"] or "")

    def test_wrong_shape_server_is_not_connect_failure(self):
        conn = _make_conn()
        # secsgem decode error: live peer, wrong protocol.
        conn._classify_secs_error(SecsError("secs reply decode failed: unexpected SECS-II item"))
        assert conn.results["success"] is False
        assert "refused" not in (conn.results["error"] or "")

    def test_document_gate_blocks_false_positive(self):
        conn = _make_conn()
        conn._secs_response_seen = False
        conn._document_gate()
        assert conn.results["success"] is False
        assert conn.results["error"] == "No SECS/GEM response received"


class TestProtoFlow:
    def _flow(self, scanner, **overrides):
        import oida.protocols.secs.cli_runner as runner_mod

        conn = _make_conn(**overrides)
        real = runner_mod.SecsScanner
        runner_mod.SecsScanner = lambda args_dict: scanner
        try:
            conn.proto_flow()
        finally:
            runner_mod.SecsScanner = real
        conn.scanner = scanner
        return conn

    def test_full_flow(self):
        scanner = MagicMock()
        scanner.equipment_status.return_value = STATUS
        conn = self._flow(scanner)
        assert conn.results["data"]["status"] == STATUS
        assert conn._secs_response_seen is True
        scanner.configure.assert_called_once_with("127.0.0.1", 5000, 5.0, 0)

    def test_sv_read_flow(self):
        scanner = MagicMock()
        scanner.equipment_status.return_value = STATUS
        scanner.read_status_variables.return_value = [734]
        conn = self._flow(scanner, read_svs="7001")
        assert conn.results["data"]["sv_values"] == {"svids": [7001], "values": [734]}

    def test_ec_read_flow(self):
        scanner = MagicMock()
        scanner.equipment_status.return_value = STATUS
        scanner.read_equipment_constants.return_value = [412]
        conn = self._flow(scanner, read_ecs="8001")
        assert conn.results["data"]["ec_values"] == {"ecids": [8001], "values": [412]}

    def test_survey_failure_is_finding_not_scan_failure(self):
        scanner = MagicMock()
        scanner.equipment_status.return_value = STATUS
        scanner.list_status_variables.side_effect = SecsError("S1F11 failed")
        conn = self._flow(scanner)
        assert conn.results["data"]["status_variables"] == {"error": "S1F11 failed"}
        assert conn._secs_response_seen is True
        assert conn.results["success"] is not False

    def test_read_error_is_finding_not_scan_failure(self):
        scanner = MagicMock()
        scanner.equipment_status.return_value = STATUS
        scanner.read_status_variables.side_effect = SecsError("S1F3 failed")
        conn = self._flow(scanner, read_svs="7001")
        assert conn.results["data"]["sv_values"].get("error")
        assert conn._secs_response_seen is True

    def test_skip_survey(self):
        scanner = MagicMock()
        scanner.equipment_status.return_value = STATUS
        conn = self._flow(scanner, skip_survey=True, read_svs="7001")
        assert "status_variables" not in conn.results["data"]
        assert "alarms" not in conn.results["data"]
        scanner.list_status_variables.assert_not_called()
        assert "sv_values" in conn.results["data"]

    def test_bad_spec_fails_before_network(self):
        scanner = MagicMock()
        conn = self._flow(scanner, read_svs="seven")
        assert conn.results["success"] is False
        assert "Bad id" in (conn.results["error"] or "")
        scanner.configure.assert_not_called()

    def test_connect_failure_stops_flow(self):
        e = SecsError("HSMS link failed: [Errno 111] Connection refused")
        e.__cause__ = ConnectionRefusedError("[Errno 111] Connection refused")
        scanner = MagicMock()
        scanner.equipment_status.side_effect = e
        conn = self._flow(scanner)
        assert conn.results["success"] is False

    def test_security_findings(self):
        scanner = MagicMock()
        scanner.equipment_status.return_value = STATUS
        conn = self._flow(scanner)
        assert conn.logger.security_finding.call_count == 2
        titles = [c.args[0] for c in conn.logger.security_finding.call_args_list]
        assert "No authentication" in titles
        assert "No encryption" in titles


class TestRemoteCommand:
    def _gated_conn(self, scanner, **overrides):
        conn = _make_conn(**overrides)
        conn.scanner = scanner
        conn._secs_response_seen = True
        conn.require_confirm = MagicMock(return_value=True)
        return conn

    def test_remote_command_requires_confirm(self):
        scanner = MagicMock()
        conn = self._gated_conn(scanner, remote_command="START")
        conn._execute_remote_command([])
        conn.require_confirm.assert_called_once()
        assert conn.require_confirm.call_args[0][0] == "remote command 'START' (S2F41)"

    def test_remote_command_refused_confirm(self):
        scanner = MagicMock()
        conn = self._gated_conn(scanner, remote_command="START")
        conn.require_confirm = MagicMock(return_value=False)
        assert conn._execute_remote_command([]) is False
        scanner.send_remote_command.assert_not_called()

    def test_remote_command_passes_params(self):
        scanner = MagicMock()
        scanner.send_remote_command.return_value = {"HCACK": 0}
        conn = self._gated_conn(scanner, remote_command="START")
        assert conn._execute_remote_command([("A", "1")]) is True
        scanner.send_remote_command.assert_called_once_with("START", [("A", "1")])
        entry = conn.results["data"]["remote_command"]
        assert entry["command"] == "START"
        assert entry["result"] == {"HCACK": 0}

    def test_remote_command_error_recorded_not_fatal(self):
        scanner = MagicMock()
        scanner.send_remote_command.side_effect = SecsError("S2F41 rejected")
        conn = self._gated_conn(scanner, remote_command="STOP")
        assert conn._execute_remote_command([]) is True
        assert conn.results["data"]["remote_command"].get("error")

    def test_no_remote_command_requested(self):
        scanner = MagicMock()
        conn = self._gated_conn(scanner)
        assert conn._execute_remote_command([]) is True
        conn.require_confirm.assert_not_called()
        assert "remote_command" not in conn.results["data"]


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


class TestIdentityDisplay:
    def test_mdln_and_softrev_displayed(self):
        conn = _make_conn()
        conn.results["data"]["status"] = STATUS
        conn.print_host_info()
        lines = [c.args[0] for c in conn.logger.display.call_args_list]
        assert any("MDLN" in line and "ETCH-200" in line for line in lines)
        assert any("SOFTREV" in line and "4.2.1" in line for line in lines)

    def test_identity_error_displayed(self):
        conn = _make_conn()
        conn.results["data"]["status"] = {
            "communication_state": "COMMUNICATING",
            "are_you_there": None,
            "identity_error": "no S1F2 reply to S1F1",
        }
        conn.print_host_info()
        lines = [c.args[0] for c in conn.logger.display.call_args_list]
        assert any("no S1F2 reply" in line for line in lines)
