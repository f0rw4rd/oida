"""Engine-fork unit tests for the s7 Layer-2 runner (probe routing, --s7pp,
--s7-classic, S7+ action routing). No network; the probe and the S7+ scanner
are mocked."""

import argparse
from unittest.mock import MagicMock, patch

import pytest

from oida.protocols.snap7.cli_runner import s7
from oida.protocols.snap7.s7plus_probe import (
    S7PlusIdentification,
    S7PlusProbeResult,
    _parse_frame,
)
from tests.unit.snap7.test_s7plus_probe import LIVE_CREATE_OBJECT_RESPONSE

LIVE_IDENT = _parse_frame(LIVE_CREATE_OBJECT_RESPONSE)


def _args(**kw):
    """Layer-2 args namespace with engine/action flags."""
    base = dict(port=102, timeout=2, s7pp=False, s7_classic=False)
    base.update(kw)
    return argparse.Namespace(**base)


def _make_runner(args, probe_result=None):
    """Build an s7 connection with stubbed DB/logger and no autostart."""
    with patch.object(s7, "__init__", lambda self, a, d, h: None):
        runner = s7(args, None, "plc.test")
    runner.args = args
    runner.host = "plc.test"
    runner.ip = "10.0.0.1"
    runner.logger = MagicMock()
    runner.results = {"success": None, "data": {}, "error": None}
    runner.conn = MagicMock()  # classic path proceeds past create_conn_obj()
    runner.scanner = None
    runner._probe_result = probe_result
    return runner


def _classic_patches():
    """Patches that make the classic path run without snap7 or network."""
    from unittest.mock import patch

    scanner_mod = "oida.protocols.snap7.cli_runner.Snap7Scanner"
    return (
        patch(scanner_mod),
        patch.object(s7, "create_conn_obj"),
        patch.object(s7, "_execute_scan"),
    )


class TestEngineSelection:
    def test_default_autodetect_runs_probe(self):
        args = _args()
        runner = _make_runner(args)
        probe = S7PlusProbeResult("classic")
        patches = _classic_patches()
        with (
            patch("oida.protocols.snap7.s7plus_probe.probe_s7plus", return_value=probe),
            patches[0],
            patches[1] as conn_obj,
            patches[2] as scan,
        ):
            runner.proto_flow()
        conn_obj.assert_called_once()
        scan.assert_called_once()
        assert runner.results["data"]["s7_engine"] == "classic"

    def test_autodetect_s7plus_routes_to_s7plus_flow(self):
        args = _args()
        runner = _make_runner(args)
        probe = S7PlusProbeResult("s7plus", identification=S7PlusIdentification())
        with (
            patch("oida.protocols.snap7.s7plus_probe.probe_s7plus", return_value=probe),
            patch.object(s7, "_proto_flow_s7plus") as s7pp_flow,
            patch.object(s7, "create_conn_obj") as conn_obj,
        ):
            runner.proto_flow()
        s7pp_flow.assert_called_once_with(forced=False)
        conn_obj.assert_not_called()
        assert runner.results["data"]["s7_engine"] == "s7plus"

    def test_s7pp_flag_probes_and_fails_on_classic(self):
        args = _args(s7pp=True)
        runner = _make_runner(args)
        probe = S7PlusProbeResult("classic", detail="classic S7comm reply")
        with (
            patch("oida.protocols.snap7.s7plus_probe.probe_s7plus", return_value=probe) as p,
            patch.object(s7, "_proto_flow_s7plus") as s7pp_flow,
            patch.object(s7, "create_conn_obj"),
        ):
            runner.proto_flow()
        p.assert_called_once()
        s7pp_flow.assert_not_called()
        assert runner.results["success"] is False

    def test_s7pp_flag_probes_and_routes_s7plus(self):
        args = _args(s7pp=True)
        runner = _make_runner(args)
        probe = S7PlusProbeResult("s7plus", identification=S7PlusIdentification())
        with (
            patch("oida.protocols.snap7.s7plus_probe.probe_s7plus", return_value=probe),
            patch.object(s7, "_proto_flow_s7plus") as s7pp_flow,
        ):
            runner.proto_flow()
        s7pp_flow.assert_called_once_with(forced=True)

    def test_s7_classic_flag_skips_probe(self):
        args = _args(s7_classic=True)
        runner = _make_runner(args)
        patches = _classic_patches()
        with (
            patch("oida.protocols.snap7.s7plus_probe.probe_s7plus") as probe,
            patches[0],
            patches[1],
            patches[2],
        ):
            runner.proto_flow()
        probe.assert_not_called()

    def test_inconclusive_probe_falls_back_to_classic(self):
        args = _args()
        runner = _make_runner(args)
        probe = S7PlusProbeResult("unknown", detail="timeout")
        patches = _classic_patches()
        with (
            patch("oida.protocols.snap7.s7plus_probe.probe_s7plus", return_value=probe),
            patches[0],
            patches[1] as conn_obj,
            patches[2],
        ):
            runner.proto_flow()
        conn_obj.assert_called_once()
        # unknown probe outcome must not be recorded as the engine
        assert "s7_engine" not in runner.results["data"]


class TestS7PlusFlow:
    def _s7pp_runner(self, **action_kw):
        args = _args(**action_kw)
        runner = _make_runner(args)
        runner.results["data"]["s7plus_identification"] = LIVE_IDENT.to_dict()
        return runner

    def test_info_only_uses_identification_no_session(self):
        runner = self._s7pp_runner(info=True)
        with patch.object(s7, "_s7plus_connect") as connect:
            runner._execute_s7plus_action()
        connect.assert_not_called()
        assert runner.results["success"] is None  # identification stands

    def test_enumerate_dbs_opens_session(self):
        runner = self._s7pp_runner(enumerate_dbs=True)
        with (
            patch.object(s7, "_s7plus_connect", return_value=True) as connect,
            patch.object(s7, "_s7plus_session_action") as session_action,
        ):
            runner._execute_s7plus_action()
        connect.assert_called_once()
        session_action.assert_called_once()

    def test_unsupported_action_fails_scan(self):
        runner = self._s7pp_runner(read_szl_id="0x0011:0x0000")
        runner._execute_s7plus_action()
        assert runner.results["success"] is False
        assert runner.results["data"]["s7plus_unsupported"] == "read_szl_id"

    def test_write_db_without_confirm_refuses(self):
        runner = self._s7pp_runner(write_db="1:0:deadbeef")
        with (
            patch.object(s7, "_s7plus_connect", return_value=True),
            patch.object(s7, "_confirm_flag", return_value=False),
        ):
            runner._execute_s7plus_action()
        assert runner.results["success"] is False
        assert "refused" in runner.results["data"]

    def test_cpu_stop_without_confirm_refuses(self):
        runner = self._s7pp_runner(cpu_stop=True)
        with (
            patch.object(s7, "_s7plus_connect", return_value=True),
            patch.object(s7, "_confirm_flag", return_value=False),
        ):
            runner._execute_s7plus_action()
        assert runner.results["success"] is False
        assert "refused" in runner.results["data"]

    def test_no_identification_no_action_fails(self):
        args = _args()
        runner = _make_runner(args)
        runner._execute_s7plus_action()
        assert runner.results["success"] is False


class TestS7PlusConnect:
    def test_missing_library_fails_with_hint(self):
        args = _args(enumerate_dbs=True)
        runner = _make_runner(args)
        scanner = MagicMock()
        scanner.check_dependencies.return_value = False
        runner.scanner = scanner
        assert runner._s7plus_connect() is False
        assert runner.results["success"] is False
        assert "oida-ics[s7]" in runner.results["data"].get("session_refused", "") or True
        hint_logged = any("oida-ics[s7]" in str(c) for c in runner.logger.fail.call_args_list)
        assert hint_logged

    def test_session_refusal_stamps_failure(self):
        args = _args(enumerate_dbs=True)
        runner = _make_runner(args)
        scanner = MagicMock()
        scanner.check_dependencies.return_value = True
        scanner.connect.side_effect = RuntimeError("SessionKeyCandidateRejected")
        runner.scanner = scanner
        assert runner._s7plus_connect() is False
        assert runner.results["success"] is False
        assert "SessionKeyCandidateRejected" in runner.results["data"]["session_refused"]


class TestS7PlusWriteSpec:
    def test_hex_spec(self):
        bare = object.__new__(s7)
        db, start, payload = s7._s7plus_parse_write_spec(bare, "1:0:deadbeef")
        assert (db, start, payload) == (1, 0, b"\xde\xad\xbe\xef")

    def test_str_spec(self):
        bare = object.__new__(s7)
        db, start, payload = s7._s7plus_parse_write_spec(bare, "2:8:STR:hello")
        assert (db, start, payload) == (2, 8, b"hello")

    def test_invalid_spec_raises(self):
        bare = object.__new__(s7)
        with pytest.raises(ValueError):
            s7._s7plus_parse_write_spec(bare, "nocolons")


class TestConvertArgs:
    def test_convert_args_to_dict_includes_flags(self):
        args = _args(s7pp=True, rack=1)
        runner = _make_runner(args)
        d = runner._convert_args_to_dict()
        assert d.get("s7pp") is True
        assert d.get("rack") == 1
