"""Shared helpers for the SunSpec generated-map tests (no tests in here).

Provides:
- the vendored upstream fixtures (tests/fixtures/sunspec_models) and a small,
  independent *reference layout* of a model's fixed block, so tests do not
  depend on the converter to know where a point belongs;
- a fake Modbus connection serving a SunSpec register space;
- a harness binding the real SunSpecMixin methods to a fake scanner object.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import MagicMock

import oida.protocols.modbus as _modbus_pkg

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "sunspec_models"
MAPS_DIR = Path(_modbus_pkg.__file__).parent / "register_maps" / "sunspec"
PINNED_SHA = "90b4a331dcca1d6eac69c1bead952fddcc5852e0"

# Names of the 11 hand-written maps that the generated set replaces.
OLD_MAP_FILENAMES = frozenset(
    {
        "sunspec-battery-802.json",
        "sunspec-common.json",
        "sunspec-controls-123.json",
        "sunspec-inverter-103.json",
        "sunspec-inverter-113.json",
        "sunspec-meter-201.json",
        "sunspec-meter-203.json",
        "sunspec-mppt-160.json",
        "sunspec-nameplate-120.json",
        "sunspec-single-phase-101.json",
        "sunspec-storage-124.json",
    }
)


def load_manifest() -> Dict[str, Any]:
    return json.loads((FIXTURE_DIR / "manifest.json").read_text())


def load_fixture(model_id: int) -> Dict[str, Any]:
    return json.loads((FIXTURE_DIR / f"model_{model_id}.json").read_text())


def load_legacy() -> Dict[str, Any]:
    return json.loads((FIXTURE_DIR / "legacy_maps_frozen.json").read_text())


# ---------------------------------------------------------------------------
# Reference layout of a model's fixed block (independent of the converter)
# ---------------------------------------------------------------------------


def fixed_layout(model: Dict[str, Any]) -> List[Tuple[Dict[str, Any], int]]:
    """[(point, model_relative_offset)] of the fixed block, ID at offset 0.

    Non-repeating sub-groups are inline; the walk stops at the first group
    that carries a ``count`` (a repeating group), as nothing after it has a
    fixed offset.
    """
    out: List[Tuple[Dict[str, Any], int]] = []
    off = 0

    def walk(group: Dict[str, Any]) -> bool:
        nonlocal off
        for p in group.get("points", []):
            out.append((p, off))
            off += p["size"]
        for sub in group.get("groups", []):
            if "count" in sub:
                return False
            if not walk(sub):
                return False
        return True

    walk(model["group"])
    return out


def map_shift(model_id: int) -> int:
    """Model 1 keeps the 2-register SunS marker in its map addresses."""
    return 2 if model_id == 1 else 0


def fixed_length(model: Dict[str, Any]) -> int:
    """Registers in the fixed block, header included (ID + L + data)."""
    lay = fixed_layout(model)
    return lay[-1][1] + lay[-1][0]["size"]


def expected_map_addr(model_id: int, offset: int) -> int:
    return offset + map_shift(model_id)


def reg_width(reg: Dict[str, Any]) -> int:
    """Register count of a map entry, exactly as the mixin computes it."""
    from oida.protocols.modbus.decoder import REGISTERS_PER_TYPE

    dtype = reg.get("type", "u16")
    if dtype in ("str", "string"):
        return (reg.get("length", 2) + 1) // 2
    return REGISTERS_PER_TYPE.get(dtype, 1) or 1


def reg_at(reg_map: Dict[str, Any], addr: int) -> Optional[Tuple[str, Dict[str, Any]]]:
    for name, reg in reg_map["registers"].items():
        if reg.get("address") == addr:
            return name, reg
    return None


def name_at(reg_map: Dict[str, Any], addr: int) -> str:
    found = reg_at(reg_map, addr)
    assert found is not None, f"no register at address {addr}"
    return found[0]


def point_named(model: Dict[str, Any], name: str) -> Tuple[Dict[str, Any], int]:
    for p, off in fixed_layout(model):
        if p["name"] == name:
            return p, off
    raise KeyError(name)


# ---------------------------------------------------------------------------
# Raw register builders
# ---------------------------------------------------------------------------


def words(value: Any, ptype: str, size: int) -> List[int]:
    """Encode a point value into big-endian 16-bit words (SunSpec order)."""
    if ptype == "string":
        raw = str(value).encode("ascii")[: size * 2].ljust(size * 2, b"\x00")
        return list(struct.unpack(f">{size}H", raw))
    if ptype == "float32":
        raw = struct.pack(">f", float(value))
        return list(struct.unpack(">2H", raw))
    if ptype in ("eui48", "ipaddr", "ipv6addr"):
        return [int(value) & 0xFFFF] * size if not isinstance(value, list) else value
    bits = 16 * size
    v = int(value) & ((1 << bits) - 1)
    return [(v >> (16 * (size - 1 - i))) & 0xFFFF for i in range(size)]


def model_data(model: Dict[str, Any], values: Optional[Dict[str, Any]] = None) -> List[int]:
    """Data words (after ID and L) of the fixed block, zero-filled, with values."""
    values = values or {}
    lay = fixed_layout(model)
    total = fixed_length(model)
    block = [0] * total
    for p, off in lay:
        if p["name"] in values:
            w = words(values[p["name"]], p["type"], p["size"])
            block[off : off + p["size"]] = w
    return block[2:]


def build_space(
    models: List[Tuple[int, List[int]]], base: int = 40000, end: bool = True
) -> Dict[int, int]:
    """Register space with the SunS marker, the model chain and an end marker."""
    space: Dict[int, int] = {base: 0x5375, base + 1: 0x6E53}
    cursor = base + 2
    for mid, data in models:
        space[cursor] = mid
        space[cursor + 1] = len(data)
        for i, v in enumerate(data):
            space[cursor + 2 + i] = v
        cursor += 2 + len(data)
    if end:
        space[cursor] = 0xFFFF
        space[cursor + 1] = 0
    return space


class FakeConn:
    """Serves holding registers from a dict {address: word}."""

    def __init__(self, space: Dict[int, int]):
        self.space = space

    def read_holding_registers(self, address, count=1, device_id=1, **_kw):
        resp = MagicMock()
        if any((address + i) not in self.space for i in range(count)):
            resp.isError.return_value = True
            return resp
        resp.isError.return_value = False
        resp.registers = [self.space[address + i] for i in range(count)]
        return resp

    def close(self):
        pass

    def connect(self):
        return True


class FakeLogger:
    def __init__(self):
        self.display_msgs: List[str] = []
        self.warning_msgs: List[str] = []
        self.fail_msgs: List[str] = []
        self.findings: List[Dict[str, str]] = []

    def display(self, msg=""):
        self.display_msgs.append(msg)

    def success(self, msg):
        self.display_msgs.append(msg)

    def warning(self, msg):
        self.warning_msgs.append(msg)

    def fail(self, msg):
        self.fail_msgs.append(msg)

    def debug(self, msg):
        pass

    def info(self, msg):
        pass

    def security_finding(self, title, category="", detail=""):
        self.findings.append({"title": title, "category": category, "detail": detail})


_BOUND = (
    "_handle_sunspec",
    "_sunspec_find_base",
    "_sunspec_walk_models",
    "_sunspec_read_model",
    "_sunspec_read_block",
    "_sunspec_display_raw_model",
    "_sunspec_display_mapped_model",
    "_sunspec_assess_security",
)


class Harness:
    """Real SunSpecMixin methods bound to a fake scanner object."""

    def __init__(self, space: Optional[Dict[int, int]] = None, **arg_overrides: Any):
        from oida.protocols.modbus.mixins.sunspec import SunSpecMixin

        self.logger = FakeLogger()
        self.conn = FakeConn(space if space is not None else {})
        self.results: Dict[str, Any] = {"data": {"sunspec": {}}}
        args = {"verbose": 0, "unit_id": 1, "sunspec_assess": False, "max_registers": 125}
        args.update(arg_overrides)
        self.args = SimpleNamespace(**args)
        for name in _BOUND:
            setattr(self, name, getattr(SunSpecMixin, name).__get__(self, Harness))

    def display_mapped(
        self,
        model_id: int,
        reg_map: Dict[str, Any],
        raw_data: List[int],
        data_address: int = 40002,
    ) -> Dict[str, Any]:
        result: Dict[str, Any] = {"registers": {}}
        self._sunspec_display_mapped_model(
            model_id, "Test", reg_map, raw_data, data_address, 0, result
        )
        return result

    def walk(self) -> List[Dict[str, Any]]:
        self._handle_sunspec()
        return self.results["data"]["sunspec"].get("models", [])


def make_runner(monkeypatch, space: Optional[Dict[int, int]], *argv: str):
    """The real ``modbus`` runner wired to a fake device, ready for ``run()``.

    ``space=None`` makes the connect step fail (conn stays falsy), exercising
    the runner's connect-failure stamping. Only the network edge is faked.
    """
    import argparse

    from oida.protocols.modbus.cli_runner import modbus
    from oida.protocols.modbus.proto_args import proto_args

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="protocol")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-v", "--verbose", action="count", default=0)
    common.add_argument("--format", default=None)
    common.add_argument("-o", "--output", default=None)
    proto_args(sub, [common])
    args = parser.parse_args(["modbus", "127.0.0.1", "--sunspec", *argv])
    runner = modbus(args, None, "127.0.0.1", autostart=False)

    conn = FakeConn(space) if space is not None else None
    monkeypatch.setattr("oida.protocols.modbus.scanner.ModbusScanner", MagicMock())
    monkeypatch.setattr(runner, "create_conn_obj", lambda: setattr(runner, "conn", conn))
    monkeypatch.setattr(runner, "enum_host_info", lambda: None)
    monkeypatch.setattr(runner, "print_host_info", lambda: None)
    return runner
