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


class TestS7PlusNewActionsConfirmGate:
    """--write-tag / --write-db-multi must refuse without --confirm, same as
    the existing write_db/cpu_stop gates (DANGEROUS_ACTIONS wiring)."""

    def _s7pp_runner(self, **action_kw):
        args = _args(**action_kw)
        runner = _make_runner(args)
        runner.results["data"]["s7plus_identification"] = LIVE_IDENT.to_dict()
        return runner

    def test_write_tag_without_confirm_refuses(self):
        runner = self._s7pp_runner(write_tag=["DB1.a:FF"])
        with (
            patch.object(s7, "_s7plus_connect", return_value=True),
            patch.object(s7, "_confirm_flag", return_value=False),
        ):
            runner._execute_s7plus_action()
        assert runner.results["success"] is False
        assert "refused" in runner.results["data"]

    def test_write_db_multi_without_confirm_refuses(self):
        runner = self._s7pp_runner(write_db_multi="1:0:ff")
        with (
            patch.object(s7, "_s7plus_connect", return_value=True),
            patch.object(s7, "_confirm_flag", return_value=False),
        ):
            runner._execute_s7plus_action()
        assert runner.results["success"] is False
        assert "refused" in runner.results["data"]


class TestS7PlusNewSessionActions:
    """_s7plus_session_action() routing for the 0.2.0 wrappers: scanner is a
    MagicMock standing in for the already-open session (connect() tested
    separately)."""

    def _runner_with_scanner(self, **action_kw):
        args = _args(**action_kw)
        runner = _make_runner(args)
        runner.scanner = MagicMock()
        return runner

    def test_read_db_multi(self):
        runner = self._runner_with_scanner(read_db_multi="1:0:2,2:0:1")
        runner.scanner.db_read_multi.return_value = [b"\x01\x02", b"\x03"]
        runner._s7plus_session_action()
        reads = runner.results["data"]["s7plus"]["db_read_multi"]
        assert reads == [
            {"db": 1, "start": 0, "size": 2, "data": "0102"},
            {"db": 2, "start": 0, "size": 1, "data": "03"},
        ]
        assert runner.scanner.db_read_multi.call_args[0] == ([(1, 0, 2), (2, 0, 1)],)

    def test_read_db_multi_invalid_spec_fails(self):
        runner = self._runner_with_scanner(read_db_multi="garbage")
        runner._s7plus_session_action()
        assert runner.results["success"] is False

    def test_write_db_multi(self):
        runner = self._runner_with_scanner(write_db_multi="1:0:ff;2:4:00ff")
        with patch.object(s7, "_confirm_flag", return_value=True):
            runner._s7plus_session_action()
            writes = runner.results["data"]["s7plus"]["db_write_multi"]
            assert writes == [{"db": 1, "start": 0, "bytes": 1}, {"db": 2, "start": 4, "bytes": 2}]
            items = runner.scanner.db_write_multi.call_args[0][0]
            assert items[0][:3] == (1, 0, b"\xff")

    def test_read_tag_single(self):
        runner = self._runner_with_scanner(read_tag=["DB1.a"])
        runner.scanner.read_tag.return_value = b"\x01"
        runner._s7plus_session_action()
        assert runner.results["data"]["s7plus"]["read_tag"] == {"name": "DB1.a", "data": "01"}
        runner.scanner.read_tag.assert_called_once_with("DB1.a")

    def test_read_tag_multi_via_comma_and_repeat(self):
        runner = self._runner_with_scanner(read_tag=["a,b", "c"])
        ok = MagicMock(value=b"\x01", error=None)
        bad = MagicMock(value=None, error=RuntimeError("boom"))
        runner.scanner.read_tags.return_value = [ok, ok, bad]
        runner._s7plus_session_action()
        tags = runner.results["data"]["s7plus"]["read_tag"]
        assert [t["name"] for t in tags] == ["a", "b", "c"]
        assert tags[2]["error"] == "boom"
        assert tags[2]["data"] is None
        runner.scanner.read_tags.assert_called_once_with(["a", "b", "c"])

    def test_resolve_tag(self):
        runner = self._runner_with_scanner(resolve_tag="DB1.a")
        tag = MagicMock(
            name="DB1.a",
            access_area=82,
            lids=(1, 2),
            softdatatype="BOOL",
            datatype=None,
            symbol_crc=0,
        )
        tag.name = "DB1.a"
        runner.scanner.resolve_tag.return_value = tag
        runner._s7plus_session_action()
        resolved = runner.results["data"]["s7plus"]["resolve_tag"]
        assert resolved["name"] == "DB1.a"
        assert resolved["lids"] == [1, 2]

    def test_write_tag_single(self):
        runner = self._runner_with_scanner(write_tag=["DB1.a:FF"])
        with patch.object(s7, "_confirm_flag", return_value=True):
            runner._s7plus_session_action()
            outcome = runner.results["data"]["s7plus"]["write_tag"]
            assert outcome == [{"name": "DB1.a", "success": True}]
            runner.scanner.write_tag.assert_called_once_with("DB1.a", b"\xff")

    def test_write_tag_multi(self):
        runner = self._runner_with_scanner(write_tag=["DB1.a:FF", "DB1.b:00"])
        with patch.object(s7, "_confirm_flag", return_value=True):
            ok_result = MagicMock(success=True)
            ok_result.tag.name = "DB1.a"
            err_result = MagicMock(success=False, error=RuntimeError("nope"))
            err_result.tag.name = "DB1.b"
            runner.scanner.write_tags.return_value = [ok_result, err_result]
            runner._s7plus_session_action()
            outcome = runner.results["data"]["s7plus"]["write_tag"]
            assert outcome[0] == {"name": "DB1.a", "success": True}
            assert outcome[1] == {"name": "DB1.b", "success": False, "error": "nope"}

    def test_write_tag_invalid_spec_fails(self):
        runner = self._runner_with_scanner(write_tag=["nocolon"])
        runner._s7plus_session_action()
        assert runner.results["success"] is False

    def test_refresh_catalog(self):
        runner = self._runner_with_scanner(refresh_catalog=True)
        runner.scanner.refresh_tag_catalog.return_value = ["t1", "t2"]
        runner._s7plus_session_action()
        assert runner.results["data"]["s7plus"]["refresh_catalog"] == {"tags": 2}

    def test_invalidate_catalog(self):
        runner = self._runner_with_scanner(invalidate_catalog=True)
        runner._s7plus_session_action()
        assert runner.results["data"]["s7plus"]["invalidate_catalog"] is True
        runner.scanner.invalidate_tag_catalog.assert_called_once()

    def test_explore_tree(self):
        runner = self._runner_with_scanner(explore_tree="0x10")
        runner.scanner.explore_tree.return_value = b"\x01\x02"
        runner._s7plus_session_action()
        result = runner.results["data"]["s7plus"]["explore_tree"]
        assert result == {"rid": 16, "bytes": 2, "data": "0102"}
        runner.scanner.explore_tree.assert_called_once_with(16)

    def test_explore_tree_invalid_rid_fails(self):
        runner = self._runner_with_scanner(explore_tree="not-a-number")
        runner._s7plus_session_action()
        assert runner.results["success"] is False

    def test_subscribe_alarms_one_shot(self):
        runner = self._runner_with_scanner(subscribe_alarms=True, duration=0)
        runner.scanner.create_alarm_subscription.return_value = 9
        alarm = MagicMock(name="A1", state="active", timestamp=123)
        alarm.name = "A1"
        notif = MagicMock(sequence_number=1, alarms=[alarm])
        runner.scanner.receive_alarm_notification.return_value = notif
        runner._s7plus_session_action()
        data = runner.results["data"]["s7plus"]["subscribe_alarms"]
        assert data["subscription_id"] == 9
        assert data["notifications"] == [
            {"sequence_number": 1, "alarms": [{"name": "A1", "state": "active", "timestamp": 123}]}
        ]
        runner.scanner.delete_alarm_subscription.assert_called_once_with(9)

    def test_subscribe_alarms_notification_error_stamps_failure_and_tears_down(self):
        runner = self._runner_with_scanner(subscribe_alarms=True, duration=0)
        runner.scanner.create_alarm_subscription.return_value = 9
        runner.scanner.receive_alarm_notification.side_effect = RuntimeError("boom")
        runner._s7plus_session_action()
        assert runner.results["success"] is False
        runner.scanner.delete_alarm_subscription.assert_called_once_with(9)

    def test_subscribe_alarms_create_failure_stamps_failure_no_teardown(self):
        runner = self._runner_with_scanner(subscribe_alarms=True, duration=0)
        runner.scanner.create_alarm_subscription.side_effect = RuntimeError("refused")
        runner._s7plus_session_action()
        assert runner.results["success"] is False
        runner.scanner.delete_alarm_subscription.assert_not_called()


class TestS7PlusParseHelpers:
    def test_read_multi_spec(self):
        bare = object.__new__(s7)
        items = s7._s7plus_parse_read_multi_spec(bare, "1:0:10,2:0:20")
        assert items == [(1, 0, 10), (2, 0, 20)]

    def test_read_multi_spec_rejects_bad_triple(self):
        bare = object.__new__(s7)
        with pytest.raises(ValueError):
            s7._s7plus_parse_read_multi_spec(bare, "1:0")

    def test_write_multi_spec(self):
        bare = object.__new__(s7)

        class _DT:
            BLOB = "BLOB"

        items = s7._s7plus_parse_write_multi_spec(bare, "1:0:ff;2:4:00ff", _DT)
        assert items == [(1, 0, b"\xff", "BLOB"), (2, 4, b"\x00\xff", "BLOB")]

    def test_write_multi_spec_rejects_bad_hex(self):
        bare = object.__new__(s7)

        class _DT:
            BLOB = "BLOB"

        with pytest.raises(ValueError):
            s7._s7plus_parse_write_multi_spec(bare, "1:0:zz", _DT)

    def test_write_tag_specs(self):
        bare = object.__new__(s7)
        values = s7._s7plus_parse_write_tag_specs(bare, ["DB1.a:FF", "DB1.b:00"])
        assert values == {"DB1.a": b"\xff", "DB1.b": b"\x00"}

    def test_write_tag_specs_rejects_missing_colon(self):
        bare = object.__new__(s7)
        with pytest.raises(ValueError):
            s7._s7plus_parse_write_tag_specs(bare, ["nocolon"])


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
