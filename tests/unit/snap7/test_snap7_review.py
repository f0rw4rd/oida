#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Regression tests for a code-review finding in
``oida.protocols.snap7.mixins.slot_scan.SlotScanMixin._scan_single_slot``.

Bug: ``client.disconnect()`` was only called on the happy path, at the end
of the detailed-info build. If anything in that block (display-string
formatting, series identification, device-name lookup) raised, control fell
straight to the outer ``except Exception`` and the connection was leaked.
S7-300/400 CPUs support very few concurrent connections, and ``scan_slots()``
probes ~10 rack/slot combinations per host, so a leaked session per raise can
exhaust the PLC's connection resources and break subsequent legitimate
probes.

Fixture/mocking style follows tests/unit/snap7/test_slot_scan.py.
"""

import argparse
import signal
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from oida.protocols.snap7.cli_runner import s7
from oida.protocols.snap7.s7plus_probe import parse_create_object_response

from oida.protocols.snap7.mixins.slot_scan import SlotScanMixin
from oida.protocols.snap7.mixins.device_info import DeviceInfoMixin


class MockSlotScanHost(SlotScanMixin, DeviceInfoMixin):
    """Mock host class providing attributes the SlotScanMixin expects."""

    def __init__(self):
        self.logger = Mock()
        self.timeout = 5
        self.host = "192.168.1.100"
        self.port = 102
        self.args = {}
        self.password = ""
        self.read_only = True
        self.read_values = False
        self.max_dbs = 100
        self.interface = "eth0"

    def get_target_info(self):
        return (self.host, self.port)

    def report_credential(self, *a, **kw):
        pass


class TestScanSingleSlotDisconnectOnError(unittest.TestCase):
    """Test that a connected client is always disconnected, even on raise."""

    def setUp(self):
        self.host = MockSlotScanHost()

    @patch("oida.protocols.snap7.scanner._get_order_code_extended")
    @patch("oida.protocols.snap7.scanner._get_snap7_client")
    @patch(
        "oida.utils.protocol_helpers.ConnectionHelper.resolve_hostname",
        return_value="192.168.1.100",
    )
    def test_disconnect_called_when_info_build_raises(
        self, mock_resolve, mock_snap7_client, mock_oc_ext
    ):
        """A raise while building the detailed info must still disconnect."""
        mock_client_cls = Mock()
        mock_client_instance = Mock()
        mock_client_instance.get_connected.return_value = True
        mock_client_instance.get_cpu_state.return_value = "S7CpuStatusRun"
        mock_client_instance.read_szl.return_value = bytes(100)
        mock_client_cls.Client.return_value = mock_client_instance
        mock_snap7_client.return_value = mock_client_cls

        # get_cpu_state()/read_szl() succeed, but the device-name lookup
        # further down the detailed-info block raises.
        mock_oc_ext.return_value = {
            "code": "6ES7 511-1AK02-0AB0",
            "firmware": "V2.9.0",
            "bootloader": "V4.1.0",
        }

        with patch(
            "oida.protocols.snap7.device_lookup.lookup_device_name",
            side_effect=RuntimeError("lookup boom"),
        ):
            result = self.host._scan_single_slot("192.168.1.100", 102, 0, 1, detailed=True)

        self.assertIsNone(result)
        mock_client_instance.disconnect.assert_called_once()

    @patch("oida.protocols.snap7.scanner._get_order_code_extended")
    @patch("oida.protocols.snap7.scanner._get_snap7_client")
    @patch(
        "oida.utils.protocol_helpers.ConnectionHelper.resolve_hostname",
        return_value="192.168.1.100",
    )
    def test_disconnect_called_once_on_success(self, mock_resolve, mock_snap7_client, mock_oc_ext):
        """Happy path: disconnect still called exactly once, info returned."""
        mock_client_cls = Mock()
        mock_client_instance = Mock()
        mock_client_instance.get_connected.return_value = True
        mock_client_instance.get_cpu_state.return_value = "S7CpuStatusRun"
        mock_client_instance.read_szl.return_value = bytes(100)
        mock_client_cls.Client.return_value = mock_client_instance
        mock_snap7_client.return_value = mock_client_cls

        mock_oc_ext.return_value = {
            "code": "6ES7 511-1AK02-0AB0",
            "firmware": "V2.9.0",
            "bootloader": "V4.1.0",
        }

        with patch(
            "oida.protocols.snap7.device_lookup.lookup_device_name",
            return_value="CPU 1511-1 PN",
        ):
            result = self.host._scan_single_slot("192.168.1.100", 102, 0, 1, detailed=True)

        self.assertIsNotNone(result)
        self.assertEqual(result["rack"], 0)
        self.assertEqual(result["slot"], 1)
        mock_client_instance.disconnect.assert_called_once()


from oida.protocols.snap7.cli_runner import s7
from oida.protocols.snap7.s7plus_probe import parse_create_object_response

_S7PLUS_ONLY_FLAGS = [
    "browse",
    "explore_xml",
    "explore_tree",
    "refresh_catalog",
    "invalidate_catalog",
    "read_tag",
    "resolve_tag",
    "write_tag",
    "read_db_multi",
    "write_db_multi",
    "subscribe_alarms",
]


def _classic_runner(**kw):
    args = argparse.Namespace(port=102, timeout=2, s7pp=False, s7_classic=True, confirm=True, **kw)
    with patch.object(s7, "__init__", lambda self, a, d, h: None):
        r = s7(args, None, "plc.test")
    r.args = args
    r.host = "plc.test"
    r.ip = "10.0.0.1"
    r.logger = Mock()
    r.results = {"success": None, "data": {}, "error": None}
    r.conn = Mock()
    r.scanner = Mock()
    return r


@pytest.mark.parametrize("flag", _S7PLUS_ONLY_FLAGS)
def test_classic_engine_rejects_s7plus_only_flag(flag):
    value = True if flag in ("browse", "explore_xml", "explore_tree") else ["x"]
    r = _classic_runner(**{flag: value})
    with (
        patch("oida.protocols.snap7.cli_runner.Snap7Scanner"),
        patch.object(s7, "create_conn_obj") as conn,
    ):
        r.proto_flow()
    assert r.results["success"] is False, r.results
    assert flag.replace("_", "-") in r.results["error"]
    assert "S7+ engine" in r.results["error"]
    conn.assert_not_called()  # fails before connecting


def test_classic_complex_action_fallthrough_stamps_failure():
    # An action attr set that no classic branch handles must not stay None.
    r = _classic_runner()
    with patch.object(s7, "_has_action", return_value=True):
        assert r._execute_complex_action() is None
    assert r.results["success"] is False
    assert r.results["error"]


def test_classic_no_action_complex_fallthrough_keeps_success_unset():
    r = _classic_runner()
    assert r._execute_complex_action() is None
    assert r.results["success"] is None


class _Hang(Exception):
    pass


def _alarm(signum, frame):
    raise _Hang("parse did not return in 3s")


def _with_alarm(fn, *a):
    signal.signal(signal.SIGALRM, _alarm)
    signal.alarm(3)
    try:
        return fn(*a)
    except _Hang as exc:
        pytest.fail(str(exc))
    finally:
        signal.alarm(0)


def test_probe_null_sparse_array_with_huge_count_does_not_spin():
    # A3 attr_id=5 flags=0x10 (sparse array) datatype=0x00 (NULL) count=VLQ(2^35-1)
    payload = bytes([0xA3, 0x05, 0x10, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F])
    _with_alarm(parse_create_object_response, payload)


def test_probe_skip_pvalue_rejects_zero_width_and_oversized_arrays():
    from oida.protocols.snap7.s7plus_probe import _skip_pvalue

    # DT_NULL elements are zero-width: even a small count must be rejected.
    with pytest.raises(ValueError):
        _with_alarm(_skip_pvalue, bytes([0x05, 0x00]), 0, 0x10, 0x00)
    # count (VLQ 0x7F = 127) larger than the remaining bytes of a non-fixed type.
    with pytest.raises(ValueError):
        _with_alarm(_skip_pvalue, bytes([0x7F, 0x00]), 0, 0x10, 0x17)


_STRUCT_LEVEL = bytes.fromhex("00000001") + b"\x01" + bytes([0x00, 0x17])  # id, key, flags, STRUCT


def test_probe_nested_struct_does_not_raise_recursion_error():
    payload = bytes([0xA3, 0x05, 0x00, 0x17]) + _STRUCT_LEVEL * 800
    parse_create_object_response(payload)  # tolerant: no exception


def test_probe_nested_session_version_struct_does_not_raise_recursion_error():
    # attr 306 (ServerSessionVersion) goes through _scan_session_version_struct.
    payload = bytes([0xA3, 0x82, 0x32, 0x00, 0x17]) + _STRUCT_LEVEL * 800
    parse_create_object_response(payload)


def test_probe_skip_struct_depth_limit_raises_value_error():
    from oida.protocols.snap7.s7plus_probe import _skip_struct

    data = _STRUCT_LEVEL * 800
    with pytest.raises(ValueError):
        _skip_struct(data, 0)


def test_probe_moderately_nested_struct_still_parses():
    # 5 levels, innermost terminated by key 0: well under the depth cap.
    inner = bytes.fromhex("00000001") + b"\x00"
    data = _STRUCT_LEVEL * 5 + inner + b"\x00" * 5
    from oida.protocols.snap7.s7plus_probe import _skip_struct

    assert _skip_struct(data, 0) == len(data)


def _s7plus_session_runner(**kw):
    r = s7.__new__(s7)
    r.args = argparse.Namespace(confirm=True, **kw)
    r.logger = Mock()
    r.results = {"success": None, "data": {}, "error": None}
    r.scanner = Mock()
    return r


def _tag_result(name, ok, err=None):
    return SimpleNamespace(tag=SimpleNamespace(name=name), success=ok, error=err)


def test_s7plus_write_tags_partial_failure_stamps_failure():
    r = _s7plus_session_runner(write_tag=["a:00", "b:00"])
    r.scanner.write_tags.return_value = [
        _tag_result("a", True),
        _tag_result("b", False, RuntimeError("denied")),
    ]
    r._s7plus_session_action()
    assert r.results["success"] is False, r.results["data"]
    assert "b" in r.results["error"]
    # per-item detail is still recorded
    outcome = r.results["data"]["s7plus"]["write_tag"]
    assert [o["success"] for o in outcome] == [True, False]


def test_s7plus_write_tags_all_ok_leaves_success_unset():
    r = _s7plus_session_runner(write_tag=["a:00", "b:00"])
    r.scanner.write_tags.return_value = [_tag_result("a", True), _tag_result("b", True)]
    r._s7plus_session_action()
    assert r.results["success"] is None


def test_s7plus_read_tags_all_failed_stamps_failure():
    r = _s7plus_session_runner(read_tag=["a,b"])
    bad = SimpleNamespace(value=b"", error=RuntimeError("no such tag"))
    r.scanner.read_tags.return_value = [bad, bad]
    r._s7plus_session_action()
    assert r.results["success"] is False


def test_s7plus_read_tags_partial_failure_is_tolerated():
    r = _s7plus_session_runner(read_tag=["a,b"])
    good = SimpleNamespace(value=b"\x01", error=None)
    bad = SimpleNamespace(value=b"", error=RuntimeError("no such tag"))
    r.scanner.read_tags.return_value = [good, bad]
    r._s7plus_session_action()
    assert r.results["success"] is None


if __name__ == "__main__":
    unittest.main()
