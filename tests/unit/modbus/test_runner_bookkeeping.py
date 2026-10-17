"""Modbus runner: failure paths must report success=False + error, and
--tls without -p must resolve to port 802 (not the plaintext 502).

CI-safe: no network. Failure specs are rejected at validation; port tests
construct the runner with autostart=False.
"""

import argparse
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from oida.protocols.modbus.cli_runner import modbus
from oida.protocols.modbus.mixins.files import FilesMixin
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
