"""Regression: the SunSpec map loader must not abort or silently drop/overwrite a model."""

import json

import pytest

from oida.protocols.modbus.mixins.sunspec_constants import load_sunspec_model_names
from oida.protocols.modbus.mixins.sunspec_maps import load_sunspec_maps


def _dir(tmp_path, files):
    for name, content in files.items():
        data = content if isinstance(content, bytes) else json.dumps(content).encode()
        (tmp_path / name).write_bytes(data)
    return tmp_path


def _good(mid, model="m"):
    return {"sunspec_model_id": mid, "model": model, "registers": {}}


def test_invalid_utf8_file_is_skipped_not_raised(tmp_path):
    d = _dir(tmp_path, {"sunspec-1.json": _good(1), "sunspec-2.json": b"\xff\xfe{}"})
    assert set(load_sunspec_maps(maps_dir=d)) == {1}


def test_duplicate_model_id_is_a_load_failure(tmp_path):
    d = _dir(tmp_path, {"sunspec-1.json": _good(1), "sunspec-1b.json": _good(1, "other")})
    assert load_sunspec_maps(maps_dir=d)[1]["model"] == "m"  # first wins, not overwritten
    with pytest.raises(RuntimeError, match="sunspec-1b.json"):
        load_sunspec_maps(strict=True, maps_dir=d)


def test_non_integer_model_id_is_a_load_failure(tmp_path):
    d = _dir(tmp_path, {"sunspec-1.json": _good(1), "sunspec-2.json": _good("2")})
    assert set(load_sunspec_maps(maps_dir=d)) == {1}
    with pytest.raises(RuntimeError, match="sunspec-2.json"):
        load_sunspec_maps(strict=True, maps_dir=d)


def test_duplicate_model_id_in_names_raises(tmp_path):
    d = _dir(tmp_path, {"sunspec-1.json": _good(1), "sunspec-1b.json": _good(1, "other")})
    with pytest.raises(ValueError, match="duplicate"):
        load_sunspec_model_names(d)
