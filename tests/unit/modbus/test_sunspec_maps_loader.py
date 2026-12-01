"""Unit tests for the stdlib SunSpec map loader (strict and lenient modes)."""

import json

import pytest

from oida.protocols.modbus.mixins import sunspec_maps
from oida.protocols.modbus.mixins.sunspec_maps import load_sunspec_maps


@pytest.fixture(autouse=True)
def _clear_cache():
    sunspec_maps._CACHE.clear()
    yield
    sunspec_maps._CACHE.clear()


def _write(d, mid, text=None):
    (d / f"sunspec-{mid}.json").write_text(text or json.dumps({"sunspec_model_id": mid}))


def test_lenient_missing_dir_is_empty(tmp_path):
    assert load_sunspec_maps(maps_dir=tmp_path / "nope") == {}


def test_strict_missing_dir_raises(tmp_path):
    with pytest.raises(RuntimeError, match="missing"):
        load_sunspec_maps(strict=True, maps_dir=tmp_path / "nope")


def test_strict_wrong_count_raises(tmp_path):
    _write(tmp_path, 1)
    assert set(load_sunspec_maps(maps_dir=tmp_path)) == {1}
    with pytest.raises(RuntimeError, match="expected"):
        load_sunspec_maps(strict=True, maps_dir=tmp_path)


def test_strict_parse_failure_raises_lenient_logs(tmp_path, caplog):
    _write(tmp_path, 1)
    _write(tmp_path, 2, "{not json")
    with caplog.at_level("ERROR"):
        assert set(load_sunspec_maps(maps_dir=tmp_path)) == {1}
    assert "sunspec-2.json" in caplog.text
    with pytest.raises(RuntimeError, match="failed to load"):
        load_sunspec_maps(strict=True, maps_dir=tmp_path)


def test_strict_passes_with_expected_count(tmp_path, monkeypatch):
    monkeypatch.setattr(sunspec_maps, "EXPECTED_SUNSPEC_MODELS", 2)
    _write(tmp_path, 1)
    _write(tmp_path, 2)
    assert set(load_sunspec_maps(strict=True, maps_dir=tmp_path)) == {1, 2}
