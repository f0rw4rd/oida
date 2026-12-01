"""SunSpec MAC (eui48) and bitfield points display as what they are."""

import pytest

from oida.protocols.modbus.decoder import ModbusDecoder, register_count
from oida.protocols.modbus.mixins.sunspec import _load_sunspec_maps
from tests.unit.modbus._sunspec_support import Harness

# upstream eui48 is 4 registers: 2 pad bytes, then the 6 address bytes
MAC_WORDS = [0x0000, 0x00A0, 0xC914, 0x5E01]
MAC = "00:A0:C9:14:5E:01"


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


@pytest.mark.parametrize("model_id", [11, 16])
def test_generated_mac_point_spans_four_registers_and_shows_as_mac(model_id):
    reg_map = _load_sunspec_maps()[model_id]
    mac = reg_map["registers"]["mac"]
    assert register_count(mac["type"], mac) == 4
    block = _block_with(reg_map, "mac", MAC_WORDS)
    entry = Harness().display_mapped(model_id, reg_map, block)["registers"]["mac"]
    assert entry["value"] == MAC


def test_register_map_decoder_shows_mac():
    mac = _load_sunspec_maps()[11]["registers"]["mac"]
    decoded = ModbusDecoder(byte_order="big", word_order="big").decode(MAC_WORDS, mac["type"])
    assert decoded[0]["value"] == MAC
