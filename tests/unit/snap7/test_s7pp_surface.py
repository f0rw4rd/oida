#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for the extended S7+ engine surface: memory areas, block
upload, null-password probe, password-rejection stamping. No network; the
scanner and connect path are mocked (patterns from test_s7pp_engine.py)."""

from unittest.mock import MagicMock, patch

import pytest

from oida.protocols.snap7.cli_runner import s7
from oida.protocols.snap7.s7plus_probe import _parse_frame
from tests.unit.snap7.test_s7plus_probe import LIVE_CREATE_OBJECT_RESPONSE

LIVE_IDENT = _parse_frame(LIVE_CREATE_OBJECT_RESPONSE)


def _args(**kw):
    base = dict(port=102, timeout=2, s7pp=False, s7_classic=False)
    base.update(kw)
    import argparse

    return argparse.Namespace(**base)


def _make_runner(args, **action_kw):
    with patch.object(s7, "__init__", lambda self, a, d, h: None):
        runner = s7(args, None, "plc.test")
    runner.args = args
    runner.host = "plc.test"
    runner.ip = "10.0.0.1"
    runner.logger = MagicMock()
    runner.results = {"success": None, "data": {}, "error": None}
    runner.conn = MagicMock()
    runner.scanner = MagicMock()
    runner._probe_result = None
    runner.results["data"]["s7plus_identification"] = LIVE_IDENT.to_dict()
    return runner


def _connected_runner(**action_kw):
    """Runner past _s7plus_connect() with a mocked scanner."""
    runner = _make_runner(_args(**action_kw))
    runner._s7plus_connect = lambda: True
    return runner


class TestAreaReads:
    def test_read_markers_round_trip(self):
        runner = _connected_runner(read_markers="0:20")
        runner.scanner.read_area.return_value = b"OIDA-MOCK-MARKERS"
        runner._execute_s7plus_action()
        assert runner.results["success"] is None
        area_read = runner.results["data"]["s7plus"]["area_read"]
        assert area_read["area"] == "M" and area_read["size"] == 20
        assert area_read["data"] == b"OIDA-MOCK-MARKERS".hex()
        runner.scanner.read_area.assert_called_once_with("M", 0, 20)

    def test_read_inputs_uses_area_letter(self):
        runner = _connected_runner(read_inputs="0:10")
        runner.scanner.read_area.return_value = b"\x00" * 10
        runner._execute_s7plus_action()
        runner.scanner.read_area.assert_called_once_with("I", 0, 10)

    def test_read_timers_counters_route_to_native_rids(self):
        runner = _connected_runner(read_counters="0:4")
        runner.scanner.read_area.return_value = b"\x01\x02\x03\x04"
        runner._execute_s7plus_action()
        runner.scanner.read_area.assert_called_once_with("C", 0, 4)

    def test_bad_range_fails_scan(self):
        runner = _connected_runner(read_markers="no-colon")
        runner._execute_s7plus_action()
        assert runner.results["success"] is False
        runner.scanner.read_area.assert_not_called()

    def test_area_read_error_fails_scan(self):
        runner = _connected_runner(read_markers="0:4")
        runner.scanner.read_area.side_effect = RuntimeError("0x8104")
        runner._execute_s7plus_action()
        assert runner.results["success"] is False


class TestAreaWrites:
    def test_write_markers_without_confirm_refuses(self):
        runner = _connected_runner(write_markers="0:FF00")
        with patch.object(s7, "_confirm_flag", return_value=False):
            runner._execute_s7plus_action()
        assert runner.results["success"] is False
        assert "refused" in runner.results["data"]
        runner.scanner.write_area.assert_not_called()

    def test_write_markers_refusal_skips_connect(self):
        """The confirm gate fires before the session attempt, so a refused
        write on a locked PLC reports the refusal, not a session error."""
        runner = _make_runner(_args(write_markers="0:FF00"))
        runner.results["data"]["s7plus_identification"] = LIVE_IDENT.to_dict()
        with (
            patch.object(s7, "_s7plus_connect") as connect,
            patch.object(s7, "_confirm_flag", return_value=False),
        ):
            runner._execute_s7plus_action()
        connect.assert_not_called()
        assert runner.results["success"] is False
        assert runner.results["data"]["refused"] == "--write-markers requires --confirm"

    def test_write_outputs_with_confirm_writes(self):
        runner = _connected_runner(write_outputs="0:FF", confirm=True)
        with patch.object(s7, "_confirm_flag", return_value=True):
            runner._execute_s7plus_action()
        runner.scanner.write_area.assert_called_once_with("Q", 0, b"\xff")
        assert runner.results["data"]["s7plus"]["area_write"] == {
            "area": "Q",
            "start": 0,
            "bytes": 1,
        }

    def test_write_bad_hex_fails_scan(self):
        runner = _connected_runner(write_markers="0:ZZ")
        with patch.object(s7, "_confirm_flag", return_value=True):
            runner._execute_s7plus_action()
        assert runner.results["success"] is False
        runner.scanner.write_area.assert_not_called()

    def test_write_spec_parser(self):
        bare = object.__new__(s7)
        assert s7._s7plus_parse_area_write_spec(bare, "8:cafe") == (8, b"\xca\xfe")
        with pytest.raises(ValueError):
            s7._s7plus_parse_area_write_spec(bare, "nohex")
        with pytest.raises(ValueError):
            s7._s7plus_parse_area_write_spec(bare, "0:QQ")


class TestBlockUpload:
    def test_upload_db_routes_to_db(self):
        runner = _connected_runner(upload_db=1)
        runner.scanner.upload_block.return_value = b"\x01\x02\x03"
        runner._execute_s7plus_action()
        runner.scanner.upload_block.assert_called_once_with("DB", 1)
        assert runner.results["data"]["s7plus"]["upload"] == {
            "type": "DB",
            "number": 1,
            "bytes": 3,
        }

    def test_upload_block_parses_type(self):
        runner = _connected_runner(upload_block="FB:10", output_file=None)
        runner.scanner.upload_block.return_value = b"fb"
        runner._execute_s7plus_action()
        runner.scanner.upload_block.assert_called_once_with("FB", 10)

    def test_upload_block_bad_spec_fails(self):
        runner = _connected_runner(upload_block="garbage")
        runner._execute_s7plus_action()
        assert runner.results["success"] is False

    def test_upload_block_unknown_type_fails(self):
        runner = _connected_runner(upload_block="XX:1")
        runner._execute_s7plus_action()
        assert runner.results["success"] is False

    def test_upload_with_output_file_writes(self):
        # safe_file_path confines -O to CWD (same policy as classic upload_db;
        # see test_snap7_integration.py::test_upload_db_writes_output_file).
        import os
        import tempfile
        from pathlib import Path

        fd, name = tempfile.mkstemp(prefix="s7pp_up_", dir=os.getcwd())
        os.close(fd)
        out = Path(name)
        try:
            runner = _connected_runner(upload_db=1, output_file=str(out))
            runner.scanner.upload_block.return_value = b"\xaa\xbb"
            runner._execute_s7plus_action()
            assert out.read_bytes() == b"\xaa\xbb"
        finally:
            out.unlink(missing_ok=True)


class TestNullPassword:
    def test_null_password_reports_level(self):
        runner = _connected_runner(null_password=True)
        runner.scanner.get_protection_level.return_value = 1
        runner._execute_s7plus_action()
        assert runner.results["data"]["s7plus"]["null_password"] == {"protection_level": 1}

    def test_null_password_unreported_level_ok(self):
        runner = _connected_runner(null_password=True)
        runner.scanner.get_protection_level.return_value = None
        runner._execute_s7plus_action()
        assert runner.results["success"] is None
        assert runner.results["data"]["s7plus"]["null_password"] == {"protection_level": None}


class TestPasswordRejection:
    def test_password_rejected_stamped_distinctly(self):
        args = _args(read_db="1:0:4")
        runner = _make_runner(args)
        runner.scanner.check_dependencies.return_value = True
        runner.scanner.connect.side_effect = RuntimeError(
            "Legitimation failed, protection level unchanged: the password was refused"
        )
        assert runner._s7plus_connect() is False
        assert "password_rejected" in runner.results["data"]
        assert "session_refused" not in runner.results["data"]

    def test_session_refused_still_default_bucket(self):
        args = _args(read_db="1:0:4")
        runner = _make_runner(args)
        runner.scanner.check_dependencies.return_value = True
        runner.scanner.connect.side_effect = RuntimeError("SessionKeyCandidateRejected")
        assert runner._s7plus_connect() is False
        assert "session_refused" in runner.results["data"]
        assert "password_rejected" not in runner.results["data"]


class TestActionRegistrySync:
    def test_area_flags_in_s7plus_actions(self):
        for attr in (
            "read_inputs",
            "read_outputs",
            "read_markers",
            "read_timers",
            "read_counters",
            "write_markers",
            "write_outputs",
            "write_inputs",
            "write_timers",
            "write_counters",
            "upload_db",
            "upload_block",
            "browse",
            "explore_xml",
            "null_password",
        ):
            assert attr in s7._S7PLUS_ACTIONS, attr

    def test_area_actions_still_gated_by_dangerous_set(self):
        for attr in (
            "write_markers",
            "write_outputs",
            "write_inputs",
            "write_timers",
            "write_counters",
        ):
            assert attr in s7.DANGEROUS_ACTIONS, attr


class TestBrowseAndExplore:
    def test_browse_stamps_symbol_tree(self):
        runner = _connected_runner(browse=True)
        runner.scanner.browse.return_value = [{"name": "DB1.speed", "data_type": "Int"}]
        runner._execute_s7plus_action()
        assert runner.results["data"]["s7plus"]["browse"] == [
            {"name": "DB1.speed", "data_type": "Int"}
        ]
        runner.scanner.browse.assert_called_once_with()

    def test_browse_error_fails_scan(self):
        runner = _connected_runner(browse=True)
        runner.scanner.browse.side_effect = RuntimeError("explore refused")
        runner._execute_s7plus_action()
        assert runner.results["success"] is False

    def test_explore_xml_stamps_chars(self):
        runner = _connected_runner(explore_xml="0")
        runner.scanner.explore_xml.return_value = "<root/>"
        runner._execute_s7plus_action()
        assert runner.results["data"]["s7plus"]["explore_xml"] == {"rid": 0, "chars": 7}
        runner.scanner.explore_xml.assert_called_once_with(0)

    def test_explore_xml_hex_rid(self):
        runner = _connected_runner(explore_xml="0x38")
        runner.scanner.explore_xml.return_value = "x"
        runner._execute_s7plus_action()
        runner.scanner.explore_xml.assert_called_once_with(0x38)

    def test_explore_xml_bad_rid_fails(self):
        runner = _connected_runner(explore_xml="nothex")
        runner._execute_s7plus_action()
        assert runner.results["success"] is False
        runner.scanner.explore_xml.assert_not_called()

    def test_explore_xml_no_stream_fails(self):
        runner = _connected_runner(explore_xml="0")
        runner.scanner.explore_xml.return_value = None
        runner._execute_s7plus_action()
        assert runner.results["success"] is False

    def test_explore_xml_writes_output_file(self):
        import os
        import tempfile
        from pathlib import Path

        fd, name = tempfile.mkstemp(prefix="s7pp_xml_", dir=os.getcwd())
        os.close(fd)
        out = Path(name)
        try:
            runner = _connected_runner(explore_xml="0", output_file=str(out))
            runner.scanner.explore_xml.return_value = "<root/>"
            runner._execute_s7plus_action()
            assert out.read_text() == "<root/>"
        finally:
            out.unlink(missing_ok=True)


class TestTlsRetryStamping:
    def test_tls_negotiated_stamps_finding(self):
        args = _args(read_db="1:0:4")
        runner = _make_runner(args)
        runner.scanner.check_dependencies.return_value = True
        runner.scanner.connect.return_value = object()
        runner.scanner.tls_negotiated = True
        assert runner._s7plus_connect() is True
        assert runner.results["data"]["tls_negotiated"] is True
        runner.logger.security_finding.assert_called()

    def test_plaintext_session_no_tls_stamp(self):
        args = _args(read_db="1:0:4")
        runner = _make_runner(args)
        runner.scanner.check_dependencies.return_value = True
        runner.scanner.connect.return_value = object()
        runner.scanner.tls_negotiated = False
        assert runner._s7plus_connect() is True
        assert "tls_negotiated" not in runner.results["data"]


class TestKeyFamilyNames:
    def test_family_names_in_identification_dict(self):
        from oida.protocols.snap7.s7plus_probe import S7PlusIdentification

        for fp, name in (
            ("00:0448ACCBD5A0BFD2", "S7-1500"),
            ("01", "S7-1200"),
            ("03:09013727CCBFBF3C", "PLCSIM/VPLC"),
        ):
            ident = S7PlusIdentification(key_fingerprint=fp)
            assert ident.to_dict()["key_family_name"] == name

    def test_unknown_family_name_omitted(self):
        from oida.protocols.snap7.s7plus_probe import S7PlusIdentification

        ident = S7PlusIdentification(key_fingerprint="07:0011223344556677")
        d = ident.to_dict()
        assert "key_family_name" not in d

    def test_no_fingerprint_no_family(self):
        from oida.protocols.snap7.s7plus_probe import S7PlusIdentification

        ident = S7PlusIdentification()
        assert "key_family_name" not in ident.to_dict()


class TestDbZeroActions:
    """DB-number-0 specs are real requests: identity checks, not truthiness
    (regression: wants_session used truthiness so -D 0 / -U 0 silently
    no-opped with success=True)."""

    def test_dump_db_zero_opens_session(self):
        runner = _connected_runner(dump_db=0)
        runner.scanner.db_read.return_value = b"\x01"
        runner._execute_s7plus_action()
        runner.scanner.db_read.assert_called_once_with(0, 0, 1024)
        assert runner.results["data"]["s7plus"]["db_read"]["db"] == 0

    def test_upload_db_zero_opens_session(self):
        runner = _connected_runner(upload_db=0, output_file=None)
        runner.scanner.upload_block.return_value = b"\x02"
        runner._execute_s7plus_action()
        runner.scanner.upload_block.assert_called_once_with("DB", 0)
        assert runner.results["data"]["s7plus"]["upload"] == {
            "type": "DB",
            "number": 0,
            "bytes": 1,
        }


class TestDbDownload:
    """--download-db on the S7+ engine: confirm-gated, db_write at offset 0,
    overwrite warning before the write. Input files must be CWD-relative
    (read_input_bytes path policy, same as -O)."""

    def test_download_db_writes_at_offset_zero(self):
        import os
        import tempfile
        from pathlib import Path

        fd, name = tempfile.mkstemp(prefix="s7pp_dl_", dir=os.getcwd())
        payload = b"\xde\xad\xbe\xef"
        os.write(fd, payload)
        os.close(fd)
        src = Path(name)
        try:
            runner = _connected_runner(download_db=name, db_target=7)
            with patch.object(s7, "_confirm_flag", return_value=True):
                runner._execute_s7plus_action()
        finally:
            src.unlink(missing_ok=True)
        runner.scanner.db_write.assert_called_once_with(7, 0, payload)
        assert runner.results["data"]["s7plus"]["download"] == {
            "type": "DB",
            "number": 7,
            "bytes": 4,
        }
        runner.logger.warning.assert_called_once()

    def test_download_db_without_confirm_refuses(self):
        import os
        import tempfile
        from pathlib import Path

        fd, name = tempfile.mkstemp(prefix="s7pp_dl_", dir=os.getcwd())
        os.write(fd, b"\x00")
        os.close(fd)
        try:
            runner = _make_runner(_args(download_db=name, db_target=7))
            with (
                patch.object(s7, "_s7plus_connect") as connect,
                patch.object(s7, "_confirm_flag", return_value=False),
            ):
                runner._execute_s7plus_action()
        finally:
            Path(name).unlink(missing_ok=True)
        connect.assert_not_called()
        assert runner.results["success"] is False
        assert runner.results["data"]["refused"] == "--download-db requires --confirm"

    def test_download_db_requires_db_target(self):
        import os
        import tempfile
        from pathlib import Path

        fd, name = tempfile.mkstemp(prefix="s7pp_dl_", dir=os.getcwd())
        os.write(fd, b"\x00")
        os.close(fd)
        try:
            runner = _connected_runner(download_db=name)
            with patch.object(s7, "_confirm_flag", return_value=True):
                runner._execute_s7plus_action()
        finally:
            Path(name).unlink(missing_ok=True)
        assert runner.results["success"] is False
        runner.scanner.db_write.assert_not_called()

    def test_download_db_missing_file_fails(self):
        runner = _connected_runner(download_db="no_such_db_file.bin", db_target=7)
        with patch.object(s7, "_confirm_flag", return_value=True):
            runner._execute_s7plus_action()
        assert runner.results["success"] is False
        runner.scanner.db_write.assert_not_called()

    def test_download_db_write_error_fails(self):
        import os
        import tempfile
        from pathlib import Path

        fd, name = tempfile.mkstemp(prefix="s7pp_dl_", dir=os.getcwd())
        os.write(fd, b"\x01\x02")
        os.close(fd)
        try:
            runner = _connected_runner(download_db=name, db_target=7)
            runner.scanner.db_write.side_effect = RuntimeError("0x8104")
            with patch.object(s7, "_confirm_flag", return_value=True):
                runner._execute_s7plus_action()
        finally:
            Path(name).unlink(missing_ok=True)
        assert runner.results["success"] is False


class TestS7PlusDisconnect:
    """cleanup() calls scanner.disconnect(conn) with the classic signature
    (regression: the S7+ override took no arg, TypeError was swallowed, and
    the session socket stayed ESTABLISHED)."""

    def test_disconnect_accepts_connection_arg(self):
        from oida.protocols.snap7.s7plus_scanner import S7PlusScanner

        scanner = object.__new__(S7PlusScanner)
        client = MagicMock()
        scanner.client = client
        scanner.tls_negotiated = True
        scanner.disconnect(object())  # must not raise
        client.disconnect.assert_called_once_with()
        assert scanner.client is None and scanner.tls_negotiated is False
