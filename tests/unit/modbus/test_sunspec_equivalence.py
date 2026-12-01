"""Equivalence of the generated SunSpec maps with the old hand-written ones.

For models 1, 101, 103, 113, 120, 123, 124, 160, 201, 203 and 802, every
register offset the old hand-written map covered (frozen from the base commit
in tests/fixtures/sunspec_models/legacy_maps_frozen.json) must exist in the
generated map with the same width, scale-factor binding (the sf register at the
same offset), access, unit and decoded value on a fixed synthetic register
block. Names may differ.

Every remaining difference is listed in ALLOWLIST with a reason. The list is
ratcheted in both directions: a difference that is not listed fails, and a
listed entry that no longer differs fails.
"""

import math

import pytest

from tests.service_gate import require_import

require_import("pymodbus", reason="pymodbus library not installed")

from oida.protocols.modbus.mixins.sunspec import _load_sunspec_maps
from tests.unit.modbus._sunspec_support import PINNED_SHA, Harness, load_legacy, reg_width

MODELS = (1, 101, 103, 113, 120, 123, 124, 160, 201, 203, 802)

_REPEAT = (
    "old map hand-expanded two instances of the repeating 'module' group; "
    "the generator expands the first instance only (documented)"
)
_STR16 = (
    "old map typed the 8-register IDStr as 'string' with the default 2-byte length; "
    "generated map is a 16-byte 'str' covering all 8 registers"
)
_ACC = (
    "hand-written map typed the energy accumulator as u16/u32, whose not-implemented "
    "value is 0xFFFF..; upstream types it acc*, whose not-implemented value is 0"
)
_ENERGY_ACC32 = (38, 40, 42, 44, 46, 48, 50, 52, 55, 57, 59, 61, 63, 65, 67, 69)
_ENERGY_ACC32 += (72, 74, 76, 78, 80, 82, 84, 86, 88, 90, 92, 94, 96, 98, 100, 102)

# (model, offset, aspect) -> reason. Aspects: missing, width, sf, access, unit,
# value, sentinel.
ALLOWLIST = {
    (101, 22, "unit"): "hand-written unit '%', upstream units 'Pct'",
    (103, 22, "unit"): "hand-written unit '%', upstream units 'Pct'",
    (113, 30, "unit"): "hand-written unit '%', upstream units 'Pct'",
    (120, 21, "unit"): "hand-written unit 'Ah', upstream units 'AH'",
    (123, 2, "unit"): "hand-written unit 's', upstream units 'Secs'",
    (123, 3, "unit"): "hand-written unit 's', upstream units 'Secs'",
    (123, 6, "unit"): "hand-written unit 's', upstream units 'Secs'",
    (123, 7, "unit"): "hand-written unit 's', upstream units 'Secs'",
    (123, 8, "unit"): "hand-written unit 's', upstream units 'Secs'",
    (123, 11, "unit"): "hand-written unit 's', upstream units 'Secs'",
    (123, 12, "unit"): "hand-written unit 's', upstream units 'Secs'",
    (123, 13, "unit"): "hand-written unit 's', upstream units 'Secs'",
    (123, 18, "unit"): "hand-written unit 's', upstream units 'Secs'",
    (123, 19, "unit"): "hand-written unit 's', upstream units 'Secs'",
    (123, 20, "unit"): "hand-written unit 's', upstream units 'Secs'",
    (124, 7, "unit"): "hand-written unit '%', upstream units '% WChaMax'",
    (124, 8, "unit"): "hand-written unit '%', upstream units '% AhrRtg'",
    (124, 9, "unit"): "hand-written unit 'Ah', upstream units 'AH'",
    (124, 12, "unit"): "hand-written unit '%', upstream units '% WDisChaMax'",
    (124, 13, "unit"): "hand-written unit '%', upstream units ' % WChaMax'",
    (124, 14, "unit"): "hand-written unit 's', upstream units 'Secs'",
    (124, 15, "unit"): "hand-written unit 's', upstream units 'Secs'",
    (124, 16, "unit"): "hand-written unit 's', upstream units 'Secs'",
    (160, 9, "unit"): "hand-written unit 's', upstream units ''",
    (160, 11, "width"): _STR16,
    (160, 11, "value"): _STR16,
    (160, 11, "sentinel"): _STR16,
    (160, 24, "unit"): "hand-written map had no unit on the timestamp; upstream units 'Secs'",
    (160, 30, "missing"): _REPEAT,
    (160, 31, "missing"): _REPEAT,
    (160, 39, "missing"): _REPEAT,
    (160, 40, "missing"): _REPEAT,
    (160, 41, "missing"): _REPEAT,
    (160, 42, "missing"): _REPEAT,
    (160, 44, "missing"): _REPEAT,
    (160, 46, "missing"): _REPEAT,
    (160, 47, "missing"): _REPEAT,
    (160, 48, "missing"): _REPEAT,
    (201, 33, "unit"): "hand-written unit '%', upstream units 'Pct'",
    (201, 34, "unit"): "hand-written unit '%', upstream units 'Pct'",
    (201, 35, "unit"): "hand-written unit '%', upstream units 'Pct'",
    (201, 36, "unit"): "hand-written unit '%', upstream units 'Pct'",
    (203, 33, "unit"): "hand-written unit '%', upstream units 'Pct'",
    (203, 34, "unit"): "hand-written unit '%', upstream units 'Pct'",
    (203, 35, "unit"): "hand-written unit '%', upstream units 'Pct'",
    (203, 36, "unit"): "hand-written unit '%', upstream units 'Pct'",
    (802, 6, "unit"): "hand-written unit '% WHRtg/day', upstream units '%WHRtg'",
    (802, 7, "unit"): "hand-written unit '%', upstream units '%WHRtg'",
    (802, 8, "unit"): "hand-written unit '%', upstream units '%WHRtg'",
    (802, 9, "unit"): "hand-written unit '%', upstream units '%WHRtg'",
    (802, 10, "unit"): "hand-written unit '%', upstream units '%WHRtg'",
    (802, 11, "unit"): "hand-written unit '%', upstream units '%WHRtg'",
    (101, 24, "sentinel"): _ACC,
    (103, 24, "sentinel"): _ACC,
    (160, 22, "sentinel"): _ACC,
    **{(model, off, "sentinel"): _ACC for model in (201, 203) for off in _ENERGY_ACC32},
}


@pytest.fixture(autouse=True)
def _stub_print_table(monkeypatch):
    import oida.utils.export_utils as eu

    monkeypatch.setattr(eu, "print_table", lambda *a, **k: None)


def _by_addr(registers):
    return {reg["address"]: (name, reg) for name, reg in registers.items()}


def _same(a, b):
    if isinstance(a, float) and isinstance(b, float) and math.isnan(a) and math.isnan(b):
        return True
    return a == b


def _sentinel_words(reg):
    dtype = reg.get("type", "u16")
    width = reg_width(reg)
    if dtype in ("i16", "sunssf"):
        return [0x8000]
    if dtype == "u16":
        return [0xFFFF]
    if dtype == "i32":
        return [0x8000, 0x0000]
    if dtype == "u32":
        return [0xFFFF, 0xFFFF]
    if dtype == "f32":
        return [0x7FC0, 0x0000]
    return [0] * width


def _entries(model_id, reg_map, block, header_end):
    result = Harness().display_mapped(model_id, reg_map, block)
    return result["registers"]


def _model_diffs(model_id):
    legacy = load_legacy()["registers"][str(model_id)]
    generated = _load_sunspec_maps()[model_id]
    assert generated.get("sunspec_models_revision") == PINNED_SHA, (
        f"model {model_id}: the loaded map is not a generated one"
    )
    new_regs = generated["registers"]
    old_by, new_by = _by_addr(legacy), _by_addr(new_regs)
    header_end = legacy["model_id"]["address"] + 2
    assert new_regs["model_id"]["address"] + 2 == header_end

    diffs = set()
    pairs = []
    for addr, (oname, oreg) in old_by.items():
        if addr not in new_by:
            diffs.add((model_id, addr, "missing"))
            continue
        nname, nreg = new_by[addr]
        pairs.append((addr, oname, oreg, nname, nreg))
        if reg_width(oreg) != reg_width(nreg):
            diffs.add((model_id, addr, "width"))
        if oreg.get("scale_factor_register") != nreg.get("scale_factor_register"):
            diffs.add((model_id, addr, "sf"))
        if oreg.get("access", "r") != nreg.get("access", "r"):
            diffs.add((model_id, addr, "access"))
        if oreg.get("unit", "") != nreg.get("unit", ""):
            diffs.add((model_id, addr, "unit"))

    end = max(a + reg_width(r) for a, (_n, r) in {**old_by, **new_by}.items())
    sf_addrs = {
        r["scale_factor_register"]
        for r in (*legacy.values(), *new_regs.values())
        if r.get("scale_factor_register") is not None
    }

    def block_for(fill):
        block = [fill(i + header_end) for i in range(end - header_end)]
        return block

    value_block = block_for(lambda a: 0xFFFE if a in sf_addrs else 100 + a)
    sentinel_block = block_for(lambda a: 0)
    for addr, (_n, oreg) in old_by.items():
        if addr in sf_addrs or addr < header_end:
            continue
        w = _sentinel_words(oreg)
        for k, word in enumerate(w):
            if addr - header_end + k < len(sentinel_block):
                sentinel_block[addr - header_end + k] = word
    for aspect, block in (("value", value_block), ("sentinel", sentinel_block)):
        old_res = _entries(model_id, {"registers": legacy}, block, header_end)
        new_res = _entries(model_id, generated, block, header_end)
        for addr, oname, _oreg, nname, _nreg in pairs:
            if addr < header_end:
                continue
            oe, ne = old_res.get(oname), new_res.get(nname)
            if oe is None and ne is None:
                continue
            if oe is None or ne is None:
                diffs.add((model_id, addr, aspect))
                continue
            keys = {"raw", "value", "access", "not_implemented"}
            if any(not _same(oe.get(k), ne.get(k)) for k in keys):
                diffs.add((model_id, addr, aspect))
    return diffs


def test_generated_maps_equivalent_to_legacy_by_offset():
    observed = set()
    for model_id in MODELS:
        observed |= _model_diffs(model_id)
    unexplained = sorted(observed - set(ALLOWLIST))
    assert not unexplained, f"differences not in ALLOWLIST: {unexplained}"
    stale = sorted(set(ALLOWLIST) - observed)
    assert not stale, f"stale ALLOWLIST entries (no longer differ): {stale}"
    for key, reason in ALLOWLIST.items():
        assert reason and isinstance(reason, str), key


def test_generated_accumulator_zero_reads_not_implemented():
    """acc* points keep their type, so a raw 0 is SunSpec's not-implemented value."""
    reg_map = _load_sunspec_maps()[103]
    wh = reg_map["registers"]["wh"]
    assert wh["type"] == "acc32"
    header_end = reg_map["registers"]["model_id"]["address"] + 2
    idx = wh["address"] - header_end
    block = [1] * (idx + 2)
    block[idx : idx + 2] = [0, 0]
    entry = Harness().display_mapped(103, reg_map, block)["registers"]["wh"]
    assert entry == {"value": None, "not_implemented": True}

    block[idx : idx + 2] = [0, 5]
    entry = Harness().display_mapped(103, reg_map, block)["registers"]["wh"]
    assert entry.get("not_implemented") is not True
    assert entry["raw"] == 5
