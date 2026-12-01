"""A repeating group that ends the model is decoded for every instance L holds.

The generated maps keep only instance 0 of a repeating group. Model 160's
MPPT modules end the model, so module k sits at a computable address and N
follows from the model length: the walk must decode all N modules (the
hand-written map before it decoded two, the first generated map only one).
"""

import json

import pytest

from tests.service_gate import require_import

require_import("pymodbus", reason="pymodbus library not installed")

from oida.protocols.modbus.convert_maps import convert_sunspec_model  # noqa: E402
from oida.protocols.modbus.mixins.sunspec import _expand_repeating_group  # noqa: E402
from tests.unit.modbus._sunspec_support import FIXTURE_DIR, MAPS_DIR, Harness  # noqa: E402

# Model 160 data block after the ID/L header: DCA_SF, DCV_SF, DCW_SF,
# DCWH_SF, Evt(2), N, TmsPer.
_FIXED_LEN = 8
_MODULE_LEN = 20


def _map160():
    return json.loads((MAPS_DIR / "sunspec-160.json").read_text())


def _module(module_id, dca_raw, dcv_raw):
    # ID, IDStr(8), DCA, DCV, DCW, DCWH(2), Tms(2), Tmp, DCSt, DCEvt(2)
    return [module_id] + [0] * 8 + [dca_raw, dcv_raw, 0, 0, 0, 0, 0, 0, 4, 0, 0]


def _raw160(n):
    fixed = [-1 & 0xFFFF, 0, 0, 0, 0, 0, n, 60]
    data = list(fixed)
    for k in range(n):
        data += _module(k + 1, 100 + k, 400 + k)
    assert len(data) == _FIXED_LEN + n * _MODULE_LEN
    return data


def test_converter_records_model_160_trailing_group():
    converted = convert_sunspec_model(FIXTURE_DIR / "model_160.json")
    assert converted["sunspec_repeating_group"] == {
        "name": "module",
        "prefix": "module_",
        "start": 10,
        "length": _MODULE_LEN,
    }
    assert "later instances decoded from the model length" in converted["notes"]


def test_converter_skips_group_nested_in_a_repeating_group():
    # 64410: repeating curves each holding repeating points; the points
    # interleave with the curves, so L cannot give a point count.
    converted = convert_sunspec_model(FIXTURE_DIR / "model_64410.json")
    assert "sunspec_repeating_group" not in converted
    assert "decoded from the model length" not in converted["notes"]


def test_shipped_map_matches_converter():
    assert _map160()["sunspec_repeating_group"]["length"] == _MODULE_LEN


def test_single_module_decodes_no_phantom_second_module():
    out = Harness().display_mapped(160, _map160(), _raw160(1))["registers"]
    assert out["module_dca"]["value"] == 10.0
    assert not any(name.startswith("module_2_") for name in out)


def test_every_module_decodes_with_shared_scale_factor():
    for n in (2, 3):
        out = Harness().display_mapped(160, _map160(), _raw160(n))["registers"]
        assert out["module_dca"]["value"] == 10.0
        assert out["module_dcv"]["value"] == 400
        for k in range(2, n + 1):
            assert out[f"module_{k}_id"]["value"] == k
            assert out[f"module_{k}_dca"]["value"] == pytest.approx((100 + k - 1) / 10)
            assert out[f"module_{k}_dcv"]["value"] == 400 + k - 1
            assert out[f"module_{k}_dc_st"]["raw"] == 4
        assert not any(name.startswith(f"module_{n + 1}_") for name in out)


def test_partial_trailing_instance_is_not_decoded():
    # L ends mid-way through a third module: only whole instances count.
    out = Harness().display_mapped(160, _map160(), _raw160(2) + [3, 0, 0])["registers"]
    assert "module_2_dca" in out
    assert not any(name.startswith("module_3_") for name in out)


def test_scale_factor_inside_the_group_shifts_per_instance():
    reg_map = {
        "sunspec_repeating_group": {"name": "g", "prefix": "g_", "start": 4, "length": 2},
        "registers": {
            "model_id": {"address": 0, "type": "u16"},
            "model_length": {"address": 1, "type": "u16"},
            "fixed_sf": {"address": 2, "type": "sunssf"},
            "pad": {"address": 3, "type": "u16"},
            "g_sf": {"address": 4, "type": "sunssf"},
            "g_val": {"address": 5, "type": "u16", "scale_factor_register": 4},
            "g_w": {"address": 5, "type": "u16", "scale_factor_register": 2},
        },
    }
    # data registers at addresses 2..9: fixed 2..3, then three 2-register instances
    expanded = _expand_repeating_group(reg_map, reg_map["registers"], 8, 2)
    assert expanded["g_3_val"] == {"address": 9, "type": "u16", "scale_factor_register": 8}
    assert expanded["g_3_w"]["scale_factor_register"] == 2
    assert "g_4_val" not in expanded


def test_map_without_group_is_unchanged():
    regs = {"a": {"address": 2, "type": "u16"}}
    assert _expand_repeating_group({"registers": regs}, regs, 50, 2) is regs
