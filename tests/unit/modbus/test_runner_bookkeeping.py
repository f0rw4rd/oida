"""Modbus runner: failure paths must report success=False + error, and
--tls without -p must resolve to port 802 (not the plaintext 502).

CI-safe: no network. Failure specs are rejected at validation; port tests
construct the runner with autostart=False.
"""

import argparse
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from oida.protocols.modbus.cli_runner import modbus
from oida.protocols.modbus.mixins.canopen import CANopenMixin
from oida.protocols.modbus.mixins.files import FilesMixin
from oida.protocols.modbus.mixins.fuzz import FuzzMixin
from oida.protocols.modbus.mixins.monitor import MonitorMixin
from oida.protocols.modbus.mixins.raw_function_codes import RawFCMixin
from oida.protocols.modbus.mixins.read_write import MapReadWriteMixin
from oida.protocols.modbus.mixins.writes import WritesMixin
from oida.protocols.modbus.proto_args import proto_args
from oida.utils.confirm_gate import ConfirmGateMixin


class _Runner(ConfirmGateMixin, WritesMixin, FilesMixin, MapReadWriteMixin):
    def __init__(self, **kw):
        kw.setdefault("confirm", True)
        self.args = SimpleNamespace(decode=None, **kw)
        self.decode_type = None
        self.endian = "big"
        self.broadcast_mode = False
        self.logger = MagicMock()
        self.results = {"success": None, "error": None, "data": {}}
        self.scanner = MagicMock()
        self.conn = object()


def _assert_failed(r):
    assert r.results["success"] is False
    assert r.results["error"]


def test_bad_write_spec():
    r = _Runner(write="100:5")
    r._handle_write()
    _assert_failed(r)


def test_bad_write_value():
    r = _Runner(write="100=abc")
    r._handle_write()
    _assert_failed(r)


def test_bad_write_coil_has_error():
    r = _Runner(write_coil="1:1")
    r._handle_write_coil()
    _assert_failed(r)


def test_write_coil_refused_has_error():
    r = _Runner(write_coil="1=1", confirm=False)
    r._handle_write_coil()
    _assert_failed(r)


@pytest.mark.parametrize("spec", ["1:1:0", "1:1:zz", "1"])
def test_bad_file_write_spec(spec):
    r = _Runner()
    r._handle_file_write(spec)
    _assert_failed(r)


def test_bad_file_read_spec():
    r = _Runner()
    r._handle_file_read("a:b")
    _assert_failed(r)


def test_bad_mask_spec():
    r = _Runner()
    r._handle_mask_write("1:2")
    _assert_failed(r)


def test_unknown_register_map_resolver():
    r = _Runner(register_map="nosuchmap_xyz")
    assert r._get_resolver() is None
    _assert_failed(r)


def test_missing_register_map_resolver():
    r = _Runner(register_map=None)
    assert r._get_resolver() is None
    _assert_failed(r)


def test_unknown_register_map_read():
    runner = modbus.__new__(modbus)
    runner.logger = MagicMock()
    runner.results = {"success": None, "error": None, "data": {}}
    runner._read_registers_from_map("nosuchmap_xyz")
    _assert_failed(runner)


def test_valid_write_stays_successful():
    r = _Runner(write="100=5", restore_on_exit=False)
    r.scanner._write_register_safe.return_value = {"success": True}
    r._handle_write()
    assert r.results["success"] is None  # run() maps None -> True
    assert not r.results["error"]


# --- remaining failure paths (device failures, bad specs, unrunnable ops) ----


class _Full(
    ConfirmGateMixin,
    WritesMixin,
    FilesMixin,
    MapReadWriteMixin,
    MonitorMixin,
    FuzzMixin,
    CANopenMixin,
    RawFCMixin,
):
    def __init__(self, **kw):
        kw.setdefault("confirm", True)
        kw.setdefault("restore_on_exit", False)
        self.decode_type = kw.pop("decode_type", None)
        self.args = SimpleNamespace(decode=None, **kw)
        self.endian = "big"
        self.broadcast_mode = False
        self.logger = MagicMock()
        self.results = {"success": None, "error": None, "data": {}}
        self.scanner = MagicMock()
        self.scanner.unit_id = 1
        self.conn = MagicMock()
        self.host = "127.0.0.1"
        self.port = 502


_SCANNER_OPS = (
    "_write_register_safe",
    "_write_multiple_registers",
    "_write_multiple_coils",
    "_write_file_record",
    "_mask_write_register",
    "_atomic_read_write",
)


def _assert_ok(r):
    assert r.results["success"] is None  # run() maps None -> True
    assert not r.results["error"]


def _failing_scanner(r):
    for name in _SCANNER_OPS:
        getattr(r.scanner, name).return_value = {"success": False, "error": "device said no"}


def _ok_scanner(r):
    for name in _SCANNER_OPS:
        getattr(r.scanner, name).return_value = {
            "success": True,
            "values_written": [1],
            "bytes_written": 1,
        }


_DEVICE_OPS = [
    ("_handle_write", {"write": "100=5"}, ()),
    ("_handle_write", {"write": "100=1.5", "decode_type": "f32"}, ()),
    ("_handle_write_coil", {"write_coil": "1=1"}, ()),
    ("_handle_write_multiple", {"write_multiple": "10=1,2"}, ()),
    ("_handle_write_multiple_coils", {"write_multiple_coils": "10=1,0"}, ()),
    ("_handle_file_write", {}, ("1:1:00ff",)),
    ("_handle_mask_write", {}, ("1:0xFF:0x00",)),
    ("_handle_atomic_rw", {}, ("0-2:10=1,2",)),
]


@pytest.mark.parametrize("handler,kw,pos", _DEVICE_OPS)
def test_device_write_failure_is_failure(handler, kw, pos):
    r = _Full(**kw)
    _failing_scanner(r)
    getattr(r, handler)(*pos)
    _assert_failed(r)
    assert "device said no" in r.results["error"]


@pytest.mark.parametrize("handler,kw,pos", _DEVICE_OPS)
def test_device_write_success_stays_success(handler, kw, pos):
    r = _Full(**kw)
    _ok_scanner(r)
    getattr(r, handler)(*pos)
    _assert_ok(r)


@pytest.mark.parametrize(
    "handler,kw",
    [
        ("_handle_write", {"write": "100=5"}),
        ("_handle_write_coil", {"write_coil": "1=1"}),
        ("_handle_write_multiple_coils", {"write_multiple_coils": "10=1,0"}),
    ],
)
def test_broadcast_write_exception_is_failure(handler, kw):
    r = _Full(**kw)
    r.broadcast_mode = True
    for name in ("write_register", "write_registers", "write_coil", "write_coils"):
        getattr(r.conn, name).side_effect = OSError("sock dead")
    getattr(r, handler)()
    _assert_failed(r)
    assert "sock dead" in r.results["error"]


def test_broadcast_write_ok_stays_success():
    r = _Full(write="100=5")
    r.broadcast_mode = True
    r._handle_write()
    _assert_ok(r)


def test_test_write_unsupported_register_type():
    r = _Full(test_write=True, register_type="input")
    r._handle_test_write()
    _assert_failed(r)


@pytest.mark.parametrize("spec", ["0-2", "0-2:10", "0-2:10=a", "a-b:10=1"])
def test_bad_atomic_spec(spec):
    r = _Full()
    r._handle_atomic_rw(spec)
    _assert_failed(r)


def _ok_result(registers=(0, 0)):
    res = MagicMock()
    res.isError.return_value = False
    res.registers = list(registers)
    return res


def _err_result():
    res = MagicMock()
    res.isError.return_value = True
    res.exception_code = 2
    return res


def test_read_name_unknown_name():
    r = _Full(register_map="generic", read_name="no_such_reg_xyz")
    r._handle_read_name()
    _assert_failed(r)


def test_read_name_device_exception():
    r = _Full(register_map="generic", read_name="setpoint_1")
    r.conn.read_holding_registers.return_value = _err_result()
    r._handle_read_name()
    _assert_failed(r)


def test_read_name_conn_exception():
    r = _Full(register_map="generic", read_name="setpoint_1")
    r.conn.read_holding_registers.side_effect = OSError("sock dead")
    r._handle_read_name()
    _assert_failed(r)


def test_read_name_valid_stays_success():
    r = _Full(register_map="generic", read_name="setpoint_1")
    r.conn.read_holding_registers.return_value = _ok_result()
    r._handle_read_name()
    _assert_ok(r)
    assert "read_name" in r.results["data"]


@pytest.mark.parametrize(
    "spec",
    [
        "noequals",  # bad format
        "no_such_reg_xyz=1",  # unknown name
        "device_status=1",  # read-only register
        "setpoint_1=notanumber",  # validation/encoding error
    ],
)
def test_write_name_rejected_specs(spec):
    r = _Full(register_map="generic", write_name=spec)
    r._handle_write_name()
    _assert_failed(r)
    r.conn.write_register.assert_not_called()
    r.conn.write_registers.assert_not_called()


def test_write_name_device_exception():
    r = _Full(register_map="generic", write_name="setpoint_1=1.5")
    r.conn.write_registers.return_value = _err_result()
    r._handle_write_name()
    _assert_failed(r)


def test_write_name_conn_exception():
    r = _Full(register_map="generic", write_name="setpoint_1=1.5")
    r.conn.write_registers.side_effect = OSError("sock dead")
    r._handle_write_name()
    _assert_failed(r)


def test_write_name_valid_stays_success():
    r = _Full(register_map="generic", write_name="setpoint_1=1.5")
    r.conn.write_registers.return_value = _ok_result()
    r._handle_write_name()
    _assert_ok(r)


def test_monitor_requires_range():
    r = _Full(monitor=True, scan_range=None)
    r._handle_monitor()
    _assert_failed(r)


def test_monitor_invalid_range():
    r = _Full(monitor=True, scan_range="zz")
    r._handle_monitor()
    _assert_failed(r)


def test_monitor_valid_stays_success():
    r = _Full(monitor=True, scan_range="0-1", duration=0.01, interval=0.0)
    with patch.object(r, "_read_register_batch", return_value={0: 1, 1: 2}):
        r._handle_monitor()
    _assert_ok(r)
    assert "monitor" in r.results["data"]


def test_fuzz_unknown_mode():
    r = _Full(fuzz_mode="bogus", fuzz_iterations=1)
    r._handle_fuzz()
    _assert_failed(r)


def test_fuzz_no_addresses():
    r = _Full(fuzz_mode="basic", fuzz_iterations=1, scan_range="zz")
    r._handle_fuzz()
    _assert_failed(r)


def test_fuzz_unknown_register_map():
    r = _Full(fuzz_mode="basic", fuzz_iterations=1, register_map="nosuchmap_xyz")
    r._handle_fuzz()
    _assert_failed(r)


def test_fuzz_function_mode_stays_success():
    r = _Full(fuzz_mode="function", fuzz_iterations=1)
    with patch.object(r, "_fuzz_function_codes", return_value={"tests": 1}):
        r._handle_fuzz()
    _assert_ok(r)


@pytest.mark.parametrize("spec", ["bad", "1:2", "999:0x1000:0"])
def test_canopen_read_bad_spec(spec):
    r = _Full(canopen_read=spec)
    r._handle_canopen_read()
    _assert_failed(r)
    r.scanner._send_mei_canopen.assert_not_called()


@pytest.mark.parametrize("spec", ["1:0x1000:0", "bad=1", "999:0x1000:0=1"])
def test_canopen_write_bad_spec(spec):
    r = _Full(canopen_write=spec)
    r._handle_canopen_write()
    _assert_failed(r)
    r.scanner._send_mei_canopen.assert_not_called()


def test_canopen_valid_stays_success():
    r = _Full(canopen_read="1:0x1000:0", canopen_write="1:0x1000:0=5")
    r.scanner._send_mei_canopen.return_value = {"value": 1}
    r._handle_canopen_read()
    r._handle_canopen_write()
    _assert_ok(r)


def test_raw_fc_no_response():
    r = _Full(raw_fc=65, payload=None)
    r.scanner.send_custom_fc.return_value = None
    r._handle_raw_fc()
    _assert_failed(r)


def test_raw_fc_device_exception_is_not_a_failure():
    # An exception reply proves the device answered; probing is the point.
    r = _Full(raw_fc=65, payload=None)
    r.scanner.send_custom_fc.return_value = {
        "is_exception": True,
        "exception_code": 1,
        "exception_name": "Illegal Function",
    }
    r._handle_raw_fc()
    _assert_ok(r)


def test_raw_fc_valid_stays_success():
    r = _Full(raw_fc=65, payload=None)
    r.scanner.send_custom_fc.return_value = {"response_payload": b"\x01"}
    r._handle_raw_fc()
    _assert_ok(r)


# --- port sentinel -------------------------------------------------------


def _build(*argv):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="protocol")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-v", "--verbose", action="count", default=0)
    common.add_argument("--format", default=None)
    common.add_argument("-o", "--output", default=None)
    proto_args(sub, [common])
    args = parser.parse_args(["modbus", "127.0.0.1", *argv])
    return modbus(args, None, "127.0.0.1", autostart=False)


def _ports(r):
    return r.args.port, r.results["port"], r.logger.extra.get("port")


def test_tls_default_port_is_802():
    assert _ports(_build("--tls")) == (802, 802, 802)


def test_explicit_port_wins_with_tls():
    assert _ports(_build("--tls", "-p", "1234")) == (1234, 1234, 1234)


def test_plaintext_default_stays_502():
    assert _ports(_build()) == (502, 502, 502)
