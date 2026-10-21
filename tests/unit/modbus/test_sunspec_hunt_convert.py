"""Regression: the SunSpec converter must not silently drop or corrupt an ``sf``."""

import json

import pytest

from oida.protocols.modbus.convert_maps import convert_sunspec_model


def _convert(tmp_path, sf):
    points = [
        {"name": "ID", "type": "uint16", "size": 1, "value": 9999},
        {"name": "L", "type": "uint16", "size": 1},
        {"name": "X", "type": "uint16", "size": 1, "sf": sf},
        {"name": "X_SF", "type": "sunssf", "size": 1},
    ]
    path = tmp_path / "model_9999.json"
    path.write_text(json.dumps({"id": 9999, "group": {"name": "m", "points": points}}))
    return convert_sunspec_model(path, [])


@pytest.mark.parametrize("sf", [["X_SF"], 5.5, True, 1000, -400, 11, -11])
def test_unsupported_or_out_of_range_sf_is_rejected(tmp_path, sf):
    with pytest.raises(ValueError, match="sf"):
        _convert(tmp_path, sf)


def test_valid_sf_forms_still_convert(tmp_path):
    assert _convert(tmp_path, "X_SF")["registers"]["x"]["scale_factor_register"] == 3
    assert _convert(tmp_path, -2)["registers"]["x"]["scale"] == pytest.approx(0.01)
    assert _convert(tmp_path, 10)["registers"]["x"]["scale"] == pytest.approx(1e10)
