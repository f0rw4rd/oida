"""Regression: --register-map reads of generated SunSpec maps (acc32/acc64, sf range)."""

from types import SimpleNamespace

import pytest

from tests.service_gate import require_import

require_import("pymodbus", reason="pymodbus library not installed")


class _Resp:
    def __init__(self, regs):
        self.registers = regs

    def isError(self):
        return False


class _Conn:
    def __init__(self, space):
        self.space = space
        self.calls = []

    def read_holding_registers(self, address, count=1, device_id=1):
        self.calls.append((address, count))
        return _Resp([self.space.get(address + i, 0) for i in range(count)])


class _Logger:
    def __getattr__(self, _name):
        return lambda *a, **k: None


def _runner(space, monkeypatch):
    import oida.utils.export_utils as eu
    from oida.protocols.modbus.cli_runner import modbus

    rows = []
    monkeypatch.setattr(eu, "print_table", lambda r, h, **k: rows.extend(r))
    inst = modbus.__new__(modbus)
    inst.logger = _Logger()
    inst.args = SimpleNamespace(verbose=0, unit_id=None)
    inst.results = {"data": {}}
    inst.conn = _Conn(space)
    return inst, rows


def test_acc_types_read_full_width_and_decode(monkeypatch):
    regs = {
        "e32": {"address": 10, "type": "acc32", "access": "r"},
        "e64": {"address": 20, "type": "acc64", "access": "r"},
    }
    space = {10: 0x0001, 11: 0x0002, 23: 5}
    inst, rows = _runner(space, monkeypatch)
    inst._read_and_display_map_registers(regs, "holding", 1, "big", "big")
    assert sorted(inst.conn.calls) == [(10, 2), (20, 4)]
    by_name = {r[0]: r for r in rows}
    assert by_name["e32"][4] == str(0x00010002)
    assert by_name["e64"][4] == "5"


def test_out_of_range_scale_factor_is_ignored(monkeypatch):
    regs = {
        "v": {"address": 1, "type": "u16", "access": "r", "scale_factor_register": 2},
        "v_sf": {"address": 2, "type": "i16", "access": "r"},
    }
    inst, rows = _runner({1: 7, 2: 0x7FFF}, monkeypatch)
    stats = inst._read_and_display_map_registers(regs, "holding", 1, "big", "big")
    assert stats["errors"] == 0
    assert {r[0]: r[4] for r in rows}["v"] == "7"
