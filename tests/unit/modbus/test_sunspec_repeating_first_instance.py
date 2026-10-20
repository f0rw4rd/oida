"""Regression: a repeating group's first instance must be decoded, not dropped.

The first generated model 160 map kept only the fixed block and lost all
per-module (MPPT) DC data.
"""

import json

from tests.service_gate import require_import

require_import("pymodbus", reason="pymodbus library not installed")

from tests.unit.modbus._sunspec_support import MAPS_DIR, Harness


def _map(mid):
    return json.loads((MAPS_DIR / f"sunspec-{mid}.json").read_text())


def test_model_160_maps_first_module_instance():
    regs = _map(160)["registers"]
    assert regs["module_dca"]["address"] == 19
    assert regs["module_dcv"]["address"] == 20
    assert regs["module_dcw"]["address"] == 21
    assert regs["module_dca"]["scale_factor_register"] == regs["dca_sf"]["address"]
    assert "first instance expanded" in _map(160)["notes"]


def test_model_160_first_module_decodes_with_scale_factor():
    reg_map = _map(160)
    # raw data excludes the ID/L header: DCA_SF, DCV_SF, DCW_SF, DCWH_SF, Evt(2), N, TmsPer
    data = [-1 & 0xFFFF, 0, 0, 0, 0, 0, 2, 60]
    module = [1] + [0] * 8 + [105, 480, 5000, 0, 0, 0, 0, 0, 4, 0, 0]
    out = Harness().display_mapped(160, reg_map, data + module)
    assert out["registers"]["module_dca"]["value"] == 10.5
    assert out["registers"]["module_dcv"]["value"] == 480
    assert out["registers"]["module_dc_st"]["raw"] == 4


def test_repeating_groups_expand_first_instance_in_every_map():
    for path in sorted(MAPS_DIR.glob("sunspec-*.json")):
        m = json.loads(path.read_text())
        if "first instance expanded" in m["notes"]:
            assert len(m["registers"]) > 2, path.name
