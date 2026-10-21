"""SunSpec bitfield points list the labels of their set bits."""

import pytest

from oida.protocols.modbus.decoder import bitfield_labels, register_count
from oida.protocols.modbus.mixins.sunspec import _load_sunspec_maps
from tests.unit.modbus._sunspec_support import Harness


@pytest.fixture(autouse=True)
def _stub_print_table(monkeypatch):
    import oida.utils.export_utils as eu

    monkeypatch.setattr(eu, "print_table", lambda *a, **k: None)


def _block_with(reg_map, name, words, fill=1):
    header_end = reg_map["registers"]["model_id"]["address"] + 2
    reg = reg_map["registers"][name]
    idx = reg["address"] - header_end
    end = max(
        r["address"] + register_count(r.get("type"), r) for r in reg_map["registers"].values()
    )
    block = [fill] * (end - header_end)
    block[idx : idx + len(words)] = words
    return block


def test_bitfield_point_lists_set_flags():
    reg_map = _load_sunspec_maps()[11]
    bits = reg_map["registers"]["cfg_st"]["bits"]
    assert bits["0"] == "LINK" and bits["5"] == "RESET_REQUIRED"
    block = _block_with(reg_map, "cfg_st", [0b100001])
    entry = Harness().display_mapped(11, reg_map, block)["registers"]["cfg_st"]
    assert entry["raw"] == 0b100001
    assert entry["flags"] == ["LINK", "RESET_REQUIRED"]

    block = _block_with(reg_map, "cfg_st", [0])
    entry = Harness().display_mapped(11, reg_map, block)["registers"]["cfg_st"]
    assert entry["flags"] == []


def test_non_bitfield_point_gets_no_flags_key():
    reg_map = _load_sunspec_maps()[103]
    block = _block_with(reg_map, "a", [7])
    entry = Harness().display_mapped(103, reg_map, block)["registers"]["a"]
    assert "flags" not in entry


@pytest.mark.parametrize(
    "bits, raw, expected",
    [
        ({"0": "A", "2": "C", "10": "K"}, 0b10000000101, ["A", "C", "K"]),
        ({"1": "B"}, 0, []),
        ({"x": "bad", "1": "B"}, 0b10, ["B"]),
        (None, 3, None),
        ({"0": "A"}, "3", None),
        ({"0": "A"}, True, None),
        ({"0": "A"}, 1.0, None),
    ],
)
def test_bitfield_labels(bits, raw, expected):
    assert bitfield_labels(bits, raw) == expected
