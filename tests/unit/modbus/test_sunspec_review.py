"""
Regression tests for a confirmed sunspec.py bug (staff-review follow-up).

Bug: `_is_not_implemented(value, dtype)` had explicit signed/unsigned dual
branches for "i16"/"i32"/"i64" but NOT for "sunssf", even though "sunssf"
is aliased to "i16" in `_SUNSPEC_TYPE_ALIASES` and therefore decodes to a
*signed* value via `_raw_regs_to_value`. The real call site in
`_sunspec_display_mapped_model` (sunspec.py:560-563) always passes the
*decoded* value, so a not-implemented sunssf register (raw 0x8000) decoded
to -32768 was never recognized as "not implemented" and was displayed/
exported as the garbage value -32768 instead of being flagged "N/I".

Fix: `_is_not_implemented` now checks `dtype in ("i16", "sunssf")` for the
combined 0x8000 / -32768 sentinel check.
"""

from oida.protocols.modbus.mixins.sunspec import (
    SunSpecMixin,
    _is_not_implemented,
    _raw_regs_to_value,
)


class FakeLogger:
    """Minimal logger mock - only `display` is exercised by print_table/callers."""

    def __init__(self):
        self.messages = []

    def display(self, msg):
        self.messages.append(msg)

    def success(self, msg):
        self.messages.append(msg)

    def warning(self, msg):
        self.messages.append(msg)

    def fail(self, msg):
        self.messages.append(msg)

    def debug(self, msg):
        pass


class FakeDisplayMixin:
    """Minimal mock exposing SunSpecMixin._sunspec_display_mapped_model bound."""

    def __init__(self):
        self.logger = FakeLogger()
        self.args = type("Args", (), {"verbose": 0})()
        self._display = SunSpecMixin._sunspec_display_mapped_model.__get__(self, type(self))


class TestIsNotImplementedSunssfDecoded:
    """
    The bug: _is_not_implemented only handled the raw-unsigned sunssf sentinel
    (0x8000), not the signed value (-32768) that _raw_regs_to_value actually
    produces for dtype="sunssf" (aliased to i16, a signed decode).
    """

    def test_sunssf_raw_unsigned_sentinel_still_flagged(self):
        """Regression guard for the raw-unsigned call site (sunspec.py:500)."""
        assert _is_not_implemented(0x8000, "sunssf") is True

    def test_sunssf_decoded_signed_sentinel_is_flagged(self):
        """
        This is the exact failure mode from the bug report: decode a raw
        not-implemented sunssf register the same way the real call site at
        sunspec.py:560 does, then check it. Fails on the pre-fix code because
        _raw_regs_to_value([0x8000], "sunssf") == -32768, and the old
        _is_not_implemented had no "sunssf" branch, so it fell through to the
        generic `value == sentinel` check against the *unsigned* 0x8000 (32768),
        and -32768 != 32768.
        """
        decoded = _raw_regs_to_value([0x8000], "sunssf")
        assert decoded == -32768
        assert _is_not_implemented(decoded, "sunssf") is True

    def test_sunssf_decoded_normal_value_not_flagged(self):
        # 0xFFFC decodes to -4 (a legitimate scale factor), must not be
        # mistaken for "not implemented".
        decoded = _raw_regs_to_value([0xFFFC], "sunssf")
        assert decoded == -4
        assert _is_not_implemented(decoded, "sunssf") is False


class TestSunspecDisplayMappedModelFlagsNotImplementedSunssf:
    """
    End-to-end-ish coverage through the real call site that triggered the bug:
    _sunspec_display_mapped_model() decodes each register via
    _raw_regs_to_value(reg_slice, dtype) and then checks
    _is_not_implemented(raw_value, dtype) before populating result_data.

    Build a minimal one-register SunSpec model map with a "sunssf" register
    whose raw wire value is the not-implemented sentinel (0x8000), and verify
    it is reported as not_implemented rather than as the decoded garbage
    value -32768.
    """

    def _reg_map(self):
        return {
            "description": "Test Model",
            "registers": {
                "SF": {
                    "address": 2,
                    "type": "sunssf",
                    "description": "not-implemented scale factor",
                }
            },
        }

    def test_not_implemented_sunssf_register_is_flagged(self):
        mixin = FakeDisplayMixin()
        result_data = {"registers": {}}

        # Raw register list starting at data_offset (JSON address 2); the SF
        # register itself is not-implemented (0x8000 on the wire).
        raw_data = [0x8000]

        mixin._display(
            model_id=999,
            name="Test Model",
            reg_map=self._reg_map(),
            raw_data=raw_data,
            data_address=40002,
            verbose=0,
            result_data=result_data,
        )

        entry = result_data["registers"]["SF"]
        assert entry["not_implemented"] is True
        assert entry["value"] is None

    def test_normal_sunssf_register_is_not_flagged(self):
        mixin = FakeDisplayMixin()
        result_data = {"registers": {}}

        # 0xFFFC decodes to -4, a legitimate (non-sentinel) scale factor.
        raw_data = [0xFFFC]

        mixin._display(
            model_id=999,
            name="Test Model",
            reg_map=self._reg_map(),
            raw_data=raw_data,
            data_address=40002,
            verbose=0,
            result_data=result_data,
        )

        entry = result_data["registers"]["SF"]
        assert "not_implemented" not in entry
        assert entry["raw"] == -4


# ---------------------------------------------------------------------------
# Failure paths must not read as false positives (decoded values). They hold
# before and after the map generation; offsets come from the loaded map, so
# the tests do not depend on register names.
# ---------------------------------------------------------------------------

import pytest  # noqa: E402

from oida.protocols.modbus.mixins.sunspec import _load_sunspec_maps  # noqa: E402
from tests.unit.modbus._sunspec_support import (  # noqa: E402
    Harness,
    build_space,
    make_runner,
    name_at,
    reg_at,
)

_MODEL_103_INFO = {"model_id": 103, "length": 50, "header_address": 40002, "data_address": 40004}


def _map_103():
    return _load_sunspec_maps()[103]


def _block_103(**by_addr):
    block = [0] * 50
    for addr, word in by_addr.items():
        block[int(addr.lstrip("a")) - 2] = word
    return block


def test_read_block_failure_is_not_decoded_values(monkeypatch):
    h = Harness(build_space([]))
    monkeypatch.setattr(h, "_sunspec_read_block", lambda *a, **k: None)
    entry = h._sunspec_read_model(_MODEL_103_INFO, {103: _map_103()}, 1, 0)
    assert "error" in entry or entry["registers"] == {}
    assert not any(
        isinstance(r, dict) and r.get("value") is not None for r in entry["registers"].values()
    )


def test_short_block_gives_na_rows_without_indexerror(monkeypatch):
    import oida.utils.export_utils as eu

    tables = []
    monkeypatch.setattr(eu, "print_table", lambda rows, headers, **k: tables.append(rows))
    h = Harness(build_space([]))
    result = h.display_mapped(103, _map_103(), [105, 106, 107])
    assert len(result["registers"]) == 3
    rows = [row for table in tables for row in table]
    assert any(row[2] == "N/A" for row in rows)
    assert len([row for row in rows if row[2] != "N/A"]) == 3


@pytest.mark.parametrize("bad_sf", [11, 0xFFF5, 0x7FFF])
def test_out_of_range_scale_factor_is_ignored(bad_sf, monkeypatch):
    import oida.utils.export_utils as eu

    monkeypatch.setattr(eu, "print_table", lambda *a, **k: None)
    reg_map = _map_103()
    name, reg = reg_at(reg_map, 2)
    sf_addr = reg["scale_factor_register"]
    block = _block_103(**{"a2": 105, f"a{sf_addr}": bad_sf})
    result = Harness().display_mapped(103, reg_map, block)
    assert result["registers"][name]["value"] == 105


def test_not_implemented_sentinels_are_flagged(monkeypatch):
    import oida.utils.export_utils as eu

    monkeypatch.setattr(eu, "print_table", lambda *a, **k: None)
    reg_map = _map_103()
    a_name, a_reg = reg_at(reg_map, 2)
    sf_addr = a_reg["scale_factor_register"]
    sf_name = name_at(reg_map, sf_addr)
    block = _block_103(**{"a2": 0xFFFF, f"a{sf_addr}": 0x8000})
    regs = Harness().display_mapped(103, reg_map, block)["registers"]
    assert regs[a_name]["not_implemented"] is True
    assert regs[sf_name]["not_implemented"] is True

    inline = {
        "registers": {
            "model_id": {"address": 0, "type": "u16"},
            "model_length": {"address": 1, "type": "u16"},
            "energy": {"address": 2, "type": "acc16"},
            "energy_ok": {"address": 3, "type": "acc16"},
        }
    }
    regs = Harness().display_mapped(9998, inline, [0, 5])["registers"]
    assert regs["energy"]["not_implemented"] is True
    assert "not_implemented" not in regs["energy_ok"]


def test_connect_failure_leaves_success_false(monkeypatch):
    monkeypatch.setattr(
        "oida.utils.protocol_helpers.probe_connect_failure_cause", lambda *a, **k: "refused"
    )
    runner = make_runner(monkeypatch, None)
    runner.run()
    assert runner.results["success"] is False
    assert runner.results["error"]
    assert "sunspec" not in runner.results["data"]
