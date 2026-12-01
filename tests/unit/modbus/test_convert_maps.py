#!/usr/bin/env python3
"""
Unit tests for the external register-map converters.

Exercises the Solarman YAML, Nymea JSON and mbmd Go converters plus the
batch `convert_directory` driver against real temp files, asserting the
concrete OIDA-format output values (addresses, types, scales, function
codes, byte/word order, enums) rather than just shapes.
"""

import ast
import json
import shutil
import sys
from pathlib import Path

import pytest

from oida.protocols.modbus import convert_maps
from tests.unit.modbus._sunspec_support import (
    FIXTURE_DIR,
    MAPS_DIR,
    PINNED_SHA,
    Harness,
    expected_map_addr,
    fixed_layout,
    fixed_length,
    load_fixture,
    map_shift,
    model_data,
    point_named,
    reg_at,
    reg_width,
)


# ---------------------------------------------------------------------------
# Solarman YAML converter
# ---------------------------------------------------------------------------


def _write(path, text):
    path.write_text(text)
    return path


class TestSolarmanConverter:
    def test_basic_conversion(self, tmp_path):
        yaml_text = """
parameters:
  - group: solar
    items:
      - name: "PV1 Power"
        uom: "W"
        scale: 1
        rule: 1
        registers: [0x00BA]
      - name: "Battery Voltage"
        uom: "V"
        scale: 0.1
        rule: 2
        registers: [187]
"""
        f = _write(tmp_path / "deye_hybrid.yaml", yaml_text)
        result = convert_maps.convert_solarman_yaml(f)

        assert result is not None
        # vendor/model derived from filename deye_hybrid -> Deye / Hybrid
        assert result["vendor"] == "Deye"
        assert result["model"] == "Hybrid"
        assert result["byte_order"] == "big"
        # No rule-4 item -> word order stays big
        assert result["word_order"] == "big"
        assert result["source"] == "home_assistant_solarman/deye_hybrid.yaml"

        regs = result["registers"]
        assert set(regs) == {"pv1_power", "battery_voltage"}

        pv1 = regs["pv1_power"]
        assert pv1["address"] == 0x00BA  # hex int register kept verbatim
        assert pv1["type"] == "u16"  # rule 1
        assert pv1["access"] == "ro"
        assert pv1["unit"] == "W"
        # scale == 1 is the default, so it is omitted
        assert "scale" not in pv1

        bat = regs["battery_voltage"]
        assert bat["address"] == 187
        assert bat["type"] == "i16"  # rule 2
        assert bat["unit"] == "V"
        assert bat["scale"] == 0.1

    def test_rule4_sets_little_word_order(self, tmp_path):
        yaml_text = """
parameters:
  - group: energy
    items:
      - name: "Total Energy"
        uom: "kWh"
        rule: 4
        registers: ["0x0010"]
"""
        f = _write(tmp_path / "growatt_mic.yaml", yaml_text)
        result = convert_maps.convert_solarman_yaml(f)

        assert result["word_order"] == "little"
        reg = result["registers"]["total_energy"]
        # rule 4 -> u32, address parsed from "0x0010" hex string
        assert reg["type"] == "u32"
        assert reg["address"] == 16

    def test_offset_negated_and_enum_lookup(self, tmp_path):
        yaml_text = """
parameters:
  - group: status
    items:
      - name: "Temp Sensor"
        uom: "C"
        rule: 2
        offset: 100
        registers: [50]
      - name: "Run Mode"
        rule: 1
        isstr: true
        registers: [60]
        lookup:
          - key: 0
            value: "Standby"
          - key: 1
            value: "Running"
"""
        f = _write(tmp_path / "sofar.yaml", yaml_text)
        result = convert_maps.convert_solarman_yaml(f)

        temp = result["registers"]["temp_sensor"]
        assert temp["offset"] == -100  # negated for standard formula

        mode = result["registers"]["run_mode"]
        assert mode["enum"] == {"0": "Standby", "1": "Running"}

    def test_single_part_filename_uses_stem_for_model(self, tmp_path):
        yaml_text = """
parameters:
  - group: g
    items:
      - name: "X"
        rule: 1
        registers: [1]
"""
        f = _write(tmp_path / "deye.yaml", yaml_text)
        result = convert_maps.convert_solarman_yaml(f)
        assert result["vendor"] == "Deye"
        assert result["model"] == "Deye"

    def test_items_without_name_or_registers_skipped(self, tmp_path):
        yaml_text = """
parameters:
  - group: g
    items:
      - name: ""
        rule: 1
        registers: [1]
      - name: "No Regs"
        rule: 1
        registers: []
      - name: "Valid"
        rule: 1
        registers: [5]
"""
        f = _write(tmp_path / "vendor_model.yaml", yaml_text)
        result = convert_maps.convert_solarman_yaml(f)
        assert list(result["registers"]) == ["valid"]

    def test_empty_or_missing_parameters_returns_none(self, tmp_path):
        f = _write(tmp_path / "empty.yaml", "other: 1\n")
        assert convert_maps.convert_solarman_yaml(f) is None

        # parameters present but produce no registers -> None
        f2 = _write(
            tmp_path / "noregs.yaml",
            "parameters:\n  - group: g\n    items: []\n",
        )
        assert convert_maps.convert_solarman_yaml(f2) is None

    def test_invalid_yaml_returns_none(self, tmp_path):
        f = _write(tmp_path / "bad.yaml", "parameters: [unclosed\n")
        assert convert_maps.convert_solarman_yaml(f) is None

    def test_unknown_rule_defaults_to_u16(self, tmp_path):
        yaml_text = """
parameters:
  - group: g
    items:
      - name: "Mystery"
        rule: 99
        registers: [7]
"""
        f = _write(tmp_path / "ven_mod.yaml", yaml_text)
        result = convert_maps.convert_solarman_yaml(f)
        assert result["registers"]["mystery"]["type"] == "u16"


# ---------------------------------------------------------------------------
# Nymea JSON converter
# ---------------------------------------------------------------------------


class TestNymeaConverter:
    def test_basic_conversion(self, tmp_path):
        data = {
            "className": "Sdm630",
            "endianness": "BigEndian",
            "registers": [
                {
                    "id": "voltagePhaseA",
                    "address": 0,
                    "size": 2,
                    "type": "float",
                    "access": "RO",
                    "unit": "V",
                    "registerType": "inputRegister",
                    "description": "Voltage phase A",
                }
            ],
            "blocks": [
                {
                    "registers": [
                        {
                            "id": "currentSum",
                            "address": 48,
                            "size": 2,
                            "type": "float",
                            "access": "RW",
                            "scaleFactor": 0.001,
                            "registerType": "holdingRegister",
                        }
                    ]
                }
            ],
        }
        d = tmp_path / "bgetech"
        d.mkdir()
        f = d / "sdm630-registers.json"
        f.write_text(json.dumps(data))

        result = convert_maps.convert_nymea_json(f)
        assert result is not None
        assert result["vendor"] == "Sdm630"
        assert result["byte_order"] == "big"
        assert result["word_order"] == "big"

        regs = result["registers"]
        assert set(regs) == {"voltagePhaseA", "currentSum"}

        v = regs["voltagePhaseA"]
        assert v["address"] == 0
        assert v["type"] == "f32"  # float + size 2
        assert v["access"] == "ro"
        assert v["unit"] == "V"
        # inputRegister -> FC 4 (non-default), so emitted
        assert v["function_code"] == 4

        c = regs["currentSum"]
        assert c["address"] == 48
        assert c["access"] == "rw"
        assert c["scale"] == 0.001
        # holdingRegister -> FC 3 (default) so function_code omitted
        assert "function_code" not in c

    def test_little_endian_and_float64(self, tmp_path):
        data = {
            "className": "Acme",
            "endianness": "LittleEndian",
            "registers": [
                {"id": "bigval", "address": 10, "size": 4, "type": "float"},
                {"id": "counter", "address": 20, "type": "uint64"},
            ],
        }
        f = tmp_path / "acme-registers.json"
        f.write_text(json.dumps(data))
        result = convert_maps.convert_nymea_json(f)

        assert result["byte_order"] == "little"
        assert result["word_order"] == "little"
        assert result["registers"]["bigval"]["type"] == "f64"  # float + size != 2
        assert result["registers"]["counter"]["type"] == "u64"  # uint64 map

    def test_type_map_and_coil_fc(self, tmp_path):
        data = {
            "className": "Mix",
            "registers": [
                {"id": "a", "address": 1, "type": "int32"},
                {"id": "b", "address": 2, "type": "string"},
                {"id": "c", "address": 3, "type": "weirdtype"},
                {"id": "d", "address": 4, "type": "uint16", "registerType": "coil"},
            ],
        }
        f = tmp_path / "mix-registers.json"
        f.write_text(json.dumps(data))
        result = convert_maps.convert_nymea_json(f)
        regs = result["registers"]
        assert regs["a"]["type"] == "i32"
        assert regs["b"]["type"] == "str"
        assert regs["c"]["type"] == "u16"  # unknown -> default u16
        assert regs["d"]["function_code"] == 1  # coil

    def test_registers_missing_id_or_address_skipped(self, tmp_path):
        data = {
            "className": "Skip",
            "registers": [
                {"id": "", "address": 1, "type": "uint16"},
                {"id": "noaddr", "type": "uint16"},
                {"id": "strAddr", "address": "0x10", "type": "uint16"},
                {"id": "ok", "address": 9, "type": "uint16"},
            ],
        }
        f = tmp_path / "skip-registers.json"
        f.write_text(json.dumps(data))
        result = convert_maps.convert_nymea_json(f)
        # only "ok" survives: empty id, missing address, and non-int address dropped
        assert list(result["registers"]) == ["ok"]

    def test_enums_collected(self, tmp_path):
        data = {
            "className": "WithEnums",
            "registers": [{"id": "state", "address": 0, "type": "uint16"}],
            "enums": [
                {
                    "name": "OperatingState",
                    "values": [
                        {"value": 1, "key": "On"},
                        {"value": 2, "key": "Off"},
                    ],
                }
            ],
        }
        f = tmp_path / "withenums-registers.json"
        f.write_text(json.dumps(data))
        result = convert_maps.convert_nymea_json(f)
        assert result["enums"]["OperatingState"] == {"1": "On", "2": "Off"}

    def test_no_registers_returns_none(self, tmp_path):
        f = tmp_path / "none-registers.json"
        f.write_text(json.dumps({"className": "Empty", "registers": []}))
        assert convert_maps.convert_nymea_json(f) is None

    def test_invalid_json_returns_none(self, tmp_path):
        f = tmp_path / "bad-registers.json"
        f.write_text("{not valid json")
        assert convert_maps.convert_nymea_json(f) is None

    def test_scalefactor_one_omitted(self, tmp_path):
        data = {
            "className": "S",
            "registers": [
                {"id": "x", "address": 0, "type": "uint16", "scaleFactor": 1},
            ],
        }
        f = tmp_path / "s-registers.json"
        f.write_text(json.dumps(data))
        result = convert_maps.convert_nymea_json(f)
        assert "scale" not in result["registers"]["x"]


# ---------------------------------------------------------------------------
# mbmd Go converter
# ---------------------------------------------------------------------------


class TestMbmdConverter:
    def test_basic_conversion_input_registers(self, tmp_path):
        go_src = """
package rs485

func init() {
    Register("ABB", NewABBProducer)
}

func (p *ABBProducer) Description() string {
    return "ABB B-Series meters"
}

var opcodes = map[Measurement]uint16{
    Power:        0x5B14, // Total active power
    VoltageL1:    0x5B00, // Voltage L1
}
"""
        f = tmp_path / "abb.go"
        f.write_text(go_src)
        result = convert_maps.convert_mbmd_go(f)

        assert result is not None
        assert result["vendor"] == "ABB"
        assert result["model"] == "ABB B-Series meters"
        assert result["byte_order"] == "big"
        assert result["source"] == "mbmd/meters/rs485/abb.go"

        regs = result["registers"]
        # CamelCase -> snake_case
        assert "power" in regs
        assert "voltage_l1" in regs

        power = regs["power"]
        assert power["address"] == 0x5B14
        assert power["type"] == "f32"
        assert power["access"] == "ro"
        assert power["description"] == "Total active power"
        # no ReadHoldingReg in source -> input registers FC 4
        assert power["function_code"] == 4

    def test_holding_register_fc_when_present(self, tmp_path):
        go_src = """
func init() { Register("SDM", NewSDMProducer) }
// uses ReadHoldingReg for everything
var opcodes = map[Measurement]uint16{
    Frequency: 70, // Grid frequency
}
"""
        f = tmp_path / "sdm.go"
        f.write_text(go_src)
        result = convert_maps.convert_mbmd_go(f)
        freq = result["registers"]["frequency"]
        assert freq["function_code"] == 3  # holding registers
        assert freq["address"] == 70  # decimal address

    def test_comment_optional_defaults_to_name(self, tmp_path):
        # A trailing "//" with nothing after it (EOF, no newline) leaves the
        # comment group empty so the converter falls back to the opcode name.
        go_src = (
            'func init() { Register("Meter", X) }\nvar opcodes = map[M]uint16{ Current: 0x10, //'
        )
        f = tmp_path / "meter.go"
        f.write_text(go_src)
        result = convert_maps.convert_mbmd_go(f)
        cur = result["registers"]["current"]
        # empty comment -> falls back to the opcode name
        assert cur["description"] == "Current"

    def test_no_register_call_returns_none(self, tmp_path):
        f = tmp_path / "registry.go"
        f.write_text("package rs485\n// no Register call here\n")
        assert convert_maps.convert_mbmd_go(f) is None

    def test_no_opcodes_returns_none(self, tmp_path):
        go_src = 'func init() { Register("Empty", X) }\n'
        f = tmp_path / "empty.go"
        f.write_text(go_src)
        assert convert_maps.convert_mbmd_go(f) is None

    def test_description_falls_back_to_meter_name(self, tmp_path):
        go_src = """
func init() { Register("NoDesc", X) }
var opcodes = map[M]uint16{ Power: 1, // p
}
"""
        f = tmp_path / "nodesc.go"
        f.write_text(go_src)
        result = convert_maps.convert_mbmd_go(f)
        assert result["model"] == "NoDesc"


# ---------------------------------------------------------------------------
# Batch directory conversion
# ---------------------------------------------------------------------------


class TestConvertDirectory:
    def test_solarman_directory(self, tmp_path):
        src = tmp_path / "src"
        defs = src / "custom_components" / "solarman" / "inverter_definitions"
        defs.mkdir(parents=True)
        (defs / "deye_hybrid.yaml").write_text(
            "parameters:\n  - group: g\n    items:\n"
            '      - name: "Power"\n        rule: 1\n        registers: [1]\n'
        )
        # services.yaml must be skipped
        (defs / "services.yaml").write_text(
            "parameters:\n  - group: g\n    items:\n"
            '      - name: "X"\n        rule: 1\n        registers: [2]\n'
        )
        out = tmp_path / "out"

        success, total = convert_maps.convert_directory(src, out, "solarman")
        assert (success, total) == (1, 1)  # services.yaml not counted

        produced = out / "solar" / "solarman-deye_hybrid.json"
        assert produced.exists()
        loaded = json.loads(produced.read_text())
        assert loaded["registers"]["power"]["address"] == 1

    def test_nymea_directory_subdir_routing(self, tmp_path):
        src = tmp_path / "src"
        sma = src / "sma"
        sma.mkdir(parents=True)
        (sma / "inverter-registers.json").write_text(
            json.dumps(
                {
                    "className": "SmaInv",
                    "registers": [{"id": "p", "address": 0, "type": "uint16"}],
                }
            )
        )
        out = tmp_path / "out"
        success, total = convert_maps.convert_directory(src, out, "nymea")
        assert (success, total) == (1, 1)
        # 'sma' parent -> routed to solar/
        assert (out / "solar" / "sma-inverter.json").exists()

    def test_nymea_directory_misc_routing(self, tmp_path):
        src = tmp_path / "src"
        unknown = src / "weirdvendor"
        unknown.mkdir(parents=True)
        (unknown / "x-registers.json").write_text(
            json.dumps(
                {
                    "className": "X",
                    "registers": [{"id": "r", "address": 0, "type": "uint16"}],
                }
            )
        )
        out = tmp_path / "out"
        convert_maps.convert_directory(src, out, "nymea")
        assert (out / "misc" / "weirdvendor-x.json").exists()

    def test_mbmd_directory_skips_infrastructure(self, tmp_path):
        src = tmp_path / "src"
        rs485 = src / "meters" / "rs485"
        rs485.mkdir(parents=True)
        (rs485 / "abb.go").write_text(
            'func init() { Register("ABB", X) }\nvar o = map[M]uint16{ Power: 0x10, // p\n}\n'
        )
        # infra files that must be skipped
        for skip in ("registry.go", "rs485.go", "producer.go", "transform.go"):
            (rs485 / skip).write_text('func init() { Register("Y", X) }\n')
        out = tmp_path / "out"
        success, total = convert_maps.convert_directory(src, out, "mbmd")
        assert (success, total) == (1, 1)
        assert (out / "meters" / "mbmd-abb.json").exists()

    def test_solarman_skipped_when_no_registers(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "deye_skip.yaml").write_text("parameters:\n  - group: g\n    items: []\n")
        out = tmp_path / "out"
        success, total = convert_maps.convert_directory(src, out, "solarman")
        assert success == 0
        assert total == 1
        assert not (out / "solar").exists() or not any((out / "solar").iterdir())

    def test_mbmd_skipped_when_no_registers(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        # Register() present but no opcodes -> convert_mbmd_go returns None
        (src / "empty.go").write_text('func init() { Register("Empty", X) }\n')
        out = tmp_path / "out"
        success, total = convert_maps.convert_directory(src, out, "mbmd")
        assert success == 0
        assert total == 1

    def test_skipped_file_not_counted_as_success(self, tmp_path):
        # nymea file with no registers -> total increments, success does not
        src = tmp_path / "src"
        d = src / "vendor"
        d.mkdir(parents=True)
        (d / "empty-registers.json").write_text(json.dumps({"className": "E", "registers": []}))
        out = tmp_path / "out"
        success, total = convert_maps.convert_directory(src, out, "nymea")
        assert success == 0
        assert total == 1

    def test_unknown_format_returns_zero(self, tmp_path):
        out = tmp_path / "out"
        assert convert_maps.convert_directory(tmp_path, out, "bogus") == (0, 0)

    @pytest.mark.parametrize(
        "parent,subdir",
        [
            ("mennekes", "evchargers"),
            ("idm", "heatpumps"),
            ("inepro", "meters"),
        ],
    )
    def test_nymea_subdir_routing_categories(self, tmp_path, parent, subdir):
        src = tmp_path / "src"
        d = src / parent
        d.mkdir(parents=True)
        (d / "dev-registers.json").write_text(
            json.dumps(
                {
                    "className": "Dev",
                    "registers": [{"id": "r", "address": 0, "type": "uint16"}],
                }
            )
        )
        out = tmp_path / "out"
        convert_maps.convert_directory(src, out, "nymea")
        assert (out / subdir / f"{parent}-dev.json").exists()

    def test_solarman_direct_path_fallback(self, tmp_path):
        # No custom_components/.../inverter_definitions tree -> source dir used directly
        src = tmp_path / "src"
        src.mkdir()
        (src / "deye_x.yaml").write_text(
            "parameters:\n  - group: g\n    items:\n"
            '      - name: "P"\n        rule: 1\n        registers: [1]\n'
        )
        out = tmp_path / "out"
        success, total = convert_maps.convert_directory(src, out, "solarman")
        assert (success, total) == (1, 1)
        assert (out / "solar" / "solarman-deye_x.json").exists()

    def test_mbmd_direct_path_fallback(self, tmp_path):
        # No meters/rs485 tree -> source dir used directly
        src = tmp_path / "src"
        src.mkdir()
        (src / "x.go").write_text(
            'func init() { Register("X", Y) }\nvar o = map[M]uint16{ Power: 0x10, // p\n}\n'
        )
        out = tmp_path / "out"
        success, total = convert_maps.convert_directory(src, out, "mbmd")
        assert (success, total) == (1, 1)


# ---------------------------------------------------------------------------
# mbmd read error path
# ---------------------------------------------------------------------------


def test_mbmd_unreadable_file_returns_none(tmp_path):
    # A directory cannot be read as text -> read_text raises -> None
    d = tmp_path / "notafile.go"
    d.mkdir()
    assert convert_maps.convert_mbmd_go(d) is None


# ---------------------------------------------------------------------------
# CLI main()
# ---------------------------------------------------------------------------


class TestMain:
    def test_main_end_to_end_nymea(self, tmp_path, monkeypatch, capsys):
        src = tmp_path / "src"
        d = src / "bgetech"
        d.mkdir(parents=True)
        (d / "meter-registers.json").write_text(
            json.dumps(
                {
                    "className": "M",
                    "registers": [{"id": "v", "address": 0, "type": "uint16"}],
                }
            )
        )
        out = tmp_path / "out"
        argv = ["convert_maps", "nymea", str(src), "-o", str(out)]
        monkeypatch.setattr("sys.argv", argv)

        # main() runs the converter and then validate_maps; both should succeed
        convert_maps.main()

        produced = out / "meters" / "bgetech-meter.json"
        assert produced.exists()
        loaded = json.loads(produced.read_text())
        assert loaded["registers"]["v"]["address"] == 0

    def test_main_missing_source_exits(self, tmp_path, monkeypatch):
        missing = tmp_path / "does_not_exist"
        argv = ["convert_maps", "nymea", str(missing)]
        monkeypatch.setattr("sys.argv", argv)
        with pytest.raises(SystemExit) as exc:
            convert_maps.main()
        assert exc.value.code == 1


# ---------------------------------------------------------------------------
# Type-map constants sanity
# ---------------------------------------------------------------------------


def test_constant_maps_round_trip():
    assert convert_maps.SOLARMAN_RULE_TO_TYPE[3] == "u32"
    assert convert_maps.NYMEA_TYPE_MAP["int64"] == "i64"
    assert convert_maps.NYMEA_REGTYPE_TO_FC["discreteInput"] == 2


# ---------------------------------------------------------------------------
# SunSpec JSON model generator (upstream sunspec/models json -> OIDA map)
# ---------------------------------------------------------------------------
#
# Pinned decisions (the tests below are the contract):
# - public API: convert_maps.sunspec_snake_case(name) -> str and
#   convert_maps.convert_sunspec_model(path, warnings=None) -> dict
#   (raises ValueError on an unmapped upstream type; appends human readable
#   strings to ``warnings`` when given).
# - CLI/driver: ``convert_directory(src, out, "sunspec")`` writes
#   ``out/sunspec/sunspec-<id>.json`` for every ``model_*.json`` in ``src``.
# - Repeating groups: the FIRST instance is expanded after the fixed block
#   (model 160 keeps its per-module MPPT data). The map's ``notes`` carries
#   "repeating group <name>: first instance expanded, rest not decoded", and so
#   does the module docstring (checked below). Everything after a repeating
#   group in the same parent has no fixed offset and is skipped.
# - acc16/32/64 stay acc* (their not-implemented value is 0, not the unsigned
#   0xFFFF.. sentinel); sunssf becomes i16; enum/bitfield become unsigned ints.
# - ``model`` is the upstream group label (fallback desc, then "Model <id>").

_UPSTREAM_TYPE_TO_OIDA = {
    "int16": "i16",
    "uint16": "u16",
    "int32": "i32",
    "uint32": "u32",
    "int64": "i64",
    "uint64": "u64",
    "float32": "f32",
    "acc16": "acc16",
    "acc32": "acc32",
    "acc64": "acc64",
    "enum16": "u16",
    "enum32": "u32",
    "bitfield16": "u16",
    "bitfield32": "u32",
    "bitfield64": "u64",
    "sunssf": "i16",
    "count": "u16",
    "pad": "u16",
}


def _pt(name, ptype, size=1, **kw):
    point = {"name": name, "type": ptype, "size": size}
    point.update(kw)
    return point


def _synthetic(model_id, points, groups=None, label="Synthetic Model"):
    group = {
        "name": f"synthetic_{model_id}",
        "type": "group",
        "points": [_pt("ID", "uint16", value=model_id), _pt("L", "uint16")] + points,
    }
    if label is not None:
        group["label"] = label
    if groups:
        group["groups"] = groups
    return {"id": model_id, "group": group}


def _write_model(directory, model):
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"model_{model['id']}.json"
    path.write_text(json.dumps(model, indent=2))
    return path


def _convert(path, warnings=None):
    return convert_maps.convert_sunspec_model(Path(path), warnings=warnings)


def _convert_fixture(model_id, warnings=None):
    return _convert(FIXTURE_DIR / f"model_{model_id}.json", warnings)


def _convert_dict(tmp_path, model, warnings=None):
    return _convert(_write_model(tmp_path / "src", model), warnings)


def _assert_layout_matches(m, model):
    """Every fixed-block point has a register at the right address and width."""
    mid = m["sunspec_model_id"]
    for point, off in fixed_layout(model):
        addr = expected_map_addr(mid, off)
        found = reg_at(m, addr)
        assert found is not None, f"model {mid}: no register at {addr} for {point['name']}"
        assert reg_width(found[1]) == point["size"], (mid, point["name"], found)


def _run_main(monkeypatch, argv):
    monkeypatch.setattr(sys, "argv", ["convert_maps", *argv])
    try:
        rc = convert_maps.main()
    except SystemExit as exc:
        rc = exc.code
    return 0 if rc is None else rc


def test_sunspec_snake_case_pairs_idempotent_nonempty():
    pairs = {
        "A": "a",
        "AphA": "aph_a",
        "A_SF": "a_sf",
        "WMaxLimPct_SF": "w_max_lim_pct_sf",
        "PPVphAB": "pp_vph_ab",
        "VArAval": "v_ar_aval",
    }
    for src, want in pairs.items():
        assert convert_maps.sunspec_snake_case(src) == want
    samples = [*pairs, *pairs.values(), "WMaxLim_Ena", "___", "", "Abc__Def", "123", "A1B2"]
    for s in samples:
        once = convert_maps.sunspec_snake_case(s)
        assert once, f"empty result for {s!r}"
        assert convert_maps.sunspec_snake_case(once) == once, s


def test_convert_model_103_shape_and_addresses():
    m = _convert_fixture(103)
    assert m["sunspec_model_id"] == 103
    assert m["standard"] == "sunspec"
    assert m["sunspec_models_revision"] == PINNED_SHA
    assert "github.com/sunspec/models" in str(m["source"])
    assert m["vendor"] == "SunSpec"
    assert m["model"] == "Inverter (Three Phase)"
    regs = m["registers"]
    assert regs["model_id"]["address"] == 0
    assert regs["model_length"]["address"] == 1
    assert regs["a"]["address"] == 2
    for name, reg in regs.items():
        assert isinstance(reg["address"], int), name
        assert isinstance(reg["type"], str), name
        assert reg["access"] in {"r", "rw"}, name
    _assert_layout_matches(m, load_fixture(103))


def test_convert_model_1_keeps_marker_and_shifts_ids():
    m = _convert_fixture(1)
    regs = m["registers"]
    assert regs["sunspec_id"]["address"] == 0
    assert regs["sunspec_id"]["type"] == "u32"
    assert regs["model_id"]["address"] == 2
    assert regs["model_length"]["address"] == 3
    assert regs["mn"]["address"] == 4
    assert regs["mn"]["type"] == "str" and regs["mn"]["length"] == 32
    assert regs["da"]["access"] == "rw"
    assert m["model"] == "Common"
    _assert_layout_matches(m, load_fixture(1))


def test_convert_model_name_fallbacks(tmp_path):
    no_label = _synthetic(63990, [_pt("X", "uint16")], label=None)
    no_label["group"]["desc"] = "Only a description"
    assert _convert_dict(tmp_path / "a", no_label)["model"] == "Only a description"
    bare = _synthetic(63991, [_pt("X", "uint16")], label=None)
    assert _convert_dict(tmp_path / "b", bare)["model"] == "Model 63991"


def test_sunspec_type_mapping_each_type(tmp_path):
    points = [_pt(f"P_{t}", t) for t in ("int16", "uint16", "sunssf", "count", "pad")]
    points += [_pt(f"P_{t}", t, 2) for t in ("int32", "uint32", "float32", "acc32")]
    points += [_pt(f"P_{t}", t, 2) for t in ("enum32", "bitfield32", "ipaddr")]
    points += [_pt(f"P_{t}", t, 4) for t in ("int64", "uint64", "acc64", "bitfield64")]
    points += [_pt("P_acc16", "acc16"), _pt("P_enum16", "enum16")]
    points += [_pt("P_bitfield16", "bitfield16"), _pt("P_eui48", "eui48", 4)]
    points += [_pt("P_ipv6addr", "ipv6addr", 8), _pt("P_string", "string", 5)]
    model = _synthetic(63980, points)
    m = _convert_dict(tmp_path, model)
    _assert_layout_matches(m, model)
    lay = fixed_layout(model)
    for point, off in lay[2:]:
        reg = reg_at(m, off)[1]
        upstream = point["type"]
        if upstream in _UPSTREAM_TYPE_TO_OIDA:
            assert reg["type"] == _UPSTREAM_TYPE_TO_OIDA[upstream], upstream
        elif upstream == "string":
            assert reg["type"] == "str" and reg["length"] == 2 * point["size"]
        else:
            assert reg_width(reg) == point["size"], upstream
    total = sum(reg_width(r) for r in m["registers"].values())
    assert total == fixed_length(model)
    # every register stays decodable / raw-displayable by the real mixin
    data = [(i % 7) + 1 for i in range(fixed_length(model) - 2)]
    result = Harness().display_mapped(63980, m, data)
    for name, reg in m["registers"].items():
        if reg["address"] >= 2:
            assert name in result["registers"], name


def test_sunspec_unmapped_type_is_never_silently_dropped(tmp_path):
    bad = _synthetic(63981, [_pt("Weird", "bogus")])
    good = _synthetic(63982, [_pt("Fine", "uint16")])
    with pytest.raises(ValueError):
        _convert_dict(tmp_path / "one", bad)
    src, out = tmp_path / "src", tmp_path / "out"
    _write_model(src, bad)
    _write_model(src, good)
    success, total = convert_maps.convert_directory(src, out, "sunspec")
    assert (success, total) == (1, 2)
    assert [p.name for p in (out / "sunspec").glob("*.json")] == ["sunspec-63982.json"]


def test_sunspec_scale_factor_binding_and_dangling(tmp_path):
    warnings = []
    m = _convert_fixture(103, warnings)
    model = load_fixture(103)
    bound = 0
    for point, off in fixed_layout(model):
        if isinstance(point.get("sf"), str):
            sf_point, sf_off = point_named(model, point["sf"])
            reg = reg_at(m, off)[1]
            assert reg["scale_factor_register"] == sf_off, point["name"]
            assert reg_at(m, sf_off)[1]["type"] in {"i16", "sunssf"}
            bound += 1
    assert bound >= 20
    assert not warnings

    # literal numeric sf -> 10**sf scale, no scale_factor_register
    lit = _synthetic(63983, [_pt("Lat", "int32", 2, sf=-2), _pt("Hi", "uint16", sf=3)])
    ml = _convert_dict(tmp_path / "lit", lit)
    assert ml["registers"]["lat"]["scale"] == pytest.approx(0.01)
    assert "scale_factor_register" not in ml["registers"]["lat"]
    assert ml["registers"]["hi"]["scale"] == pytest.approx(1000)

    # missing target and a target that lives in a skipped repeating group
    rep = {
        "name": "rep",
        "type": "group",
        "count": "N",
        "points": [_pt("Inner_SF", "sunssf")],
    }
    dangling = _synthetic(
        63984,
        [
            _pt("N", "count"),
            _pt("Gone", "uint16", sf="NOPE"),
            _pt("Far", "uint16", sf="Inner_SF"),
        ],
        groups=[rep],
    )
    w = []
    md = _convert_dict(tmp_path / "dangling", dangling, w)
    assert w, "dangling scale factors must be reported"
    valid = {r["address"] for r in md["registers"].values() if r["type"] in {"i16", "sunssf"}}
    for name in ("gone", "far"):
        assert "scale_factor_register" not in md["registers"][name], name
    for reg in md["registers"].values():
        if "scale_factor_register" in reg:
            assert reg["scale_factor_register"] in valid
    assert "NOPE" in json.dumps(md["notes"]) or any("NOPE" in s for s in w)


def test_sunspec_scale_factor_parent_scope_resolves():
    m = _convert_fixture(704)
    model = load_fixture(704)
    pf_sf, pf_sf_off = point_named(model, "PF_SF")
    sub = [g for g in model["group"]["groups"] if g["name"] == "PFWInj"][0]
    # offset of the first sub-group point = fixed length of the parent points
    off = sum(p["size"] for p in model["group"]["points"])
    assert sub["points"][0]["sf"] == "PF_SF"
    reg = reg_at(m, off)[1]
    assert reg["scale_factor_register"] == pf_sf_off


def test_sunspec_sf_points_not_named_sf_are_scale_factors_in_decoder(tmp_path):
    m = _convert_fixture(63001)
    model = load_fixture(63001)
    val, val_off = point_named(model, "int16_1")
    sf, sf_off = point_named(model, "sunssf_1")
    assert val["sf"] == "sunssf_1" and not sf["name"].lower().endswith("_sf")
    data = model_data(model, {"sunssf_1": -1, "int16_1": 50})
    result = Harness().display_mapped(63001, m, data)
    name = reg_at(m, val_off)[0]
    assert result["registers"][name]["value"] == pytest.approx(5.0)


def test_sunspec_decoder_binds_scale_by_register_not_name():
    reg_map = {
        "registers": {
            "model_id": {"address": 0, "type": "u16"},
            "model_length": {"address": 1, "type": "u16"},
            "val": {"address": 2, "type": "u16", "scale_factor_register": 3},
            "knob": {"address": 3, "type": "sunssf"},
        }
    }
    result = Harness().display_mapped(9999, reg_map, [105, 0xFFFF])
    assert result["registers"]["val"]["value"] == pytest.approx(10.5)


def test_sunspec_decoder_applies_numeric_scale():
    reg_map = {
        "registers": {
            "model_id": {"address": 0, "type": "u16"},
            "model_length": {"address": 1, "type": "u16"},
            "val": {"address": 2, "type": "u16", "scale": 0.01},
        }
    }
    result = Harness().display_mapped(9999, reg_map, [250])
    assert result["registers"]["val"]["value"] == pytest.approx(2.5)


def test_sunspec_enum_bits_units_description():
    m = _convert_fixture(103)
    st = m["registers"]["st"]
    assert st["enum"] == {
        "1": "OFF",
        "2": "SLEEPING",
        "3": "STARTING",
        "4": "MPPT",
        "5": "THROTTLED",
        "6": "SHUTTING_DOWN",
        "7": "FAULT",
        "8": "STANDBY",
    }
    evt = m["registers"]["evt1"]
    assert "enum" not in evt
    bits = evt["bits"]
    assert bits and all(isinstance(v, str) for v in bits.values())
    assert {int(k) for k in bits} >= {0, 1, 15}
    assert bits["0"] == "GROUND_FAULT"
    assert m["registers"]["a"]["unit"] == "A"
    assert m["registers"]["w"]["unit"] == "W"
    desc = m["registers"]["a"]["description"]
    assert "AC Current" in desc or "Amps" in desc
    conn = _convert_fixture(123)["registers"]["conn"]
    assert conn["enum"] == {"0": "DISCONNECT", "1": "CONNECT"}
    assert conn["access"] == "rw"
    # the mixin looks the label up as str(int(raw)): decoding keeps working
    reg_map = {
        "registers": {
            "model_id": {"address": 0, "type": "u16"},
            "model_length": {"address": 1, "type": "u16"},
            "st": dict(st, address=2),
        }
    }
    assert Harness().display_mapped(103, reg_map, [4])["registers"]["st"]["raw"] == 4


def test_sunspec_groups_flatten_skip_and_all_models_convert(tmp_path):
    # fixed block of a model with one repeating group
    # trailing=True: the group ends the model, so later instances are decoded
    # at run time from L (sunspec_repeating_group); 64410's Prof nests a
    # repeating Pt group and stays first-instance only.
    for mid, skipped, trailing in (
        (160, "module", True),
        (126, "curve", True),
        (63001, "repeating", True),
        (64410, "Prof", False),
    ):
        w = []
        m = _convert_fixture(mid, w)
        model = load_fixture(mid)
        _assert_layout_matches(m, model)
        note = "first instance mapped" if trailing else "first instance expanded"
        assert f"repeating group {skipped}: {note}" in json.dumps(m["notes"]), mid
        assert ("sunspec_repeating_group" in m) is trailing, mid
        # the first instance starts right after the fixed block; later ones are not mapped
        fixed_end = expected_map_addr(mid, fixed_length(model))
        assert reg_at(m, fixed_end) is not None, mid
    # a non-repeating nested group is flattened inline (704)
    _assert_layout_matches(_convert_fixture(704), load_fixture(704))
    # siblings after a repeating group have no fixed offset and are skipped
    rep = {"name": "rep", "type": "group", "count": "N", "points": [_pt("R1", "uint16")]}
    after = {"name": "after", "type": "group", "points": [_pt("Late", "uint16")]}
    model = _synthetic(63985, [_pt("N", "count"), _pt("Early", "uint16")], [rep, after])
    m = _convert_dict(tmp_path, model)
    assert {r["address"] for r in m["registers"].values()} == {0, 1, 2, 3, 4}
    assert "repeating group rep: first instance expanded" in json.dumps(m["notes"])
    # the choice is documented in the module docstring as well
    assert "repeating group" in (convert_maps.__doc__ or "").lower()
    assert "skip" in (convert_maps.__doc__ or "").lower()
    # every upstream model has a committed map starting with the header
    committed = sorted(MAPS_DIR.glob("sunspec-*.json"))
    assert len(committed) == 112
    for path in committed:
        reg_map = json.loads(path.read_text())
        mid = reg_map["sunspec_model_id"]
        shift = map_shift(mid)
        regs = reg_map["registers"]
        assert regs["model_id"]["address"] == shift
        assert regs["model_length"]["address"] == shift + 1


def test_sunspec_cli_exit_codes_and_no_network(tmp_path, monkeypatch):
    good_src = tmp_path / "good"
    for mid in (103, 123):
        shutil.copy(FIXTURE_DIR / f"model_{mid}.json", _mkdir(good_src))
    out = tmp_path / "out"
    assert _run_main(monkeypatch, ["sunspec", str(good_src), "-o", str(out)]) == 0
    written = sorted(p.name for p in (out / "sunspec").glob("*.json"))
    assert written == ["sunspec-103.json", "sunspec-123.json"]
    assert json.loads((out / "sunspec" / "sunspec-103.json").read_text())["sunspec_model_id"] == 103

    # missing and empty source directory: non-zero, nothing written
    for name, make in (("missing", False), ("empty", True)):
        src, dest = tmp_path / name, tmp_path / f"out_{name}"
        if make:
            src.mkdir()
        rc = _run_main(monkeypatch, ["sunspec", str(src), "-o", str(dest)])
        assert rc != 0, name
        assert not dest.exists(), name

    # a malformed file is reported and counted, the others still convert
    mixed = tmp_path / "mixed"
    shutil.copy(FIXTURE_DIR / "model_103.json", _mkdir(mixed))
    (mixed / "model_999.json").write_text("{ not json")
    mixed_out = tmp_path / "out_mixed"
    assert _run_main(monkeypatch, ["sunspec", str(mixed), "-o", str(mixed_out)]) != 0
    assert [p.name for p in (mixed_out / "sunspec").glob("*.json")] == ["sunspec-103.json"]
    assert convert_maps.convert_directory(mixed, tmp_path / "o2", "sunspec") == (1, 2)

    # stdlib json only: no network modules, and nothing imports the converter
    tree = ast.parse(Path(convert_maps.__file__).read_text())
    banned = {"urllib", "urllib3", "requests", "socket", "http", "httpx", "ssl", "aiohttp"}
    for node in ast.walk(tree):
        mods = []
        if isinstance(node, ast.Import):
            mods = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            mods = [node.module or ""]
        for mod in mods:
            assert mod.split(".")[0] not in banned, mod
    src_root = Path(convert_maps.__file__).resolve().parents[2]
    for path in src_root.rglob("*.py"):
        if path.name == "convert_maps.py":
            continue
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.ImportFrom):
                names = [node.module or "", *(a.name for a in node.names)]
            elif isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            else:
                continue
            assert not any("convert_maps" in n for n in names), path


def _mkdir(path):
    path.mkdir(parents=True, exist_ok=True)
    return path


if __name__ == "__main__":
    pytest.main([__file__, "-v"])


@pytest.mark.parametrize(
    "fmt, rel, content",
    [
        ("solarman", "a.yaml", "parameters: 5\n"),
        ("nymea", "sma/a-registers.json", '{"registers": 5}'),
        ("mbmd", "a.go", "func x( {\n"),
        ("sunspec", "model_996.json", None),
    ],
)
def test_malformed_source_file_never_aborts_the_batch(tmp_path, fmt, rel, content):
    """Every format logs and counts a bad file as failed instead of raising."""
    src = tmp_path / "src"
    bad = src / rel
    bad.parent.mkdir(parents=True)
    if fmt == "sunspec":
        shutil.copy(FIXTURE_DIR / "model_103.json", src)
        header = [
            {"name": "ID", "type": "uint16", "size": 1, "value": 996},
            {"name": "L", "type": "uint16", "size": 1},
        ]
        content = json.dumps({"id": 996, "group": {"name": "m", "points": [*header, "oops"]}})
    bad.write_text(content)

    success, total = convert_maps.convert_directory(src, tmp_path / "out", fmt)

    if fmt == "sunspec":
        assert (success, total) == (1, 2)
    else:
        assert (success, total) == (0, 1)
