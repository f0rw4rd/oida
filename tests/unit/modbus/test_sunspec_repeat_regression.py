"""Regression guard for the repeating-group contract of the sunspec converter.

The acceptance test for AC6 was changed from "repeating groups are skipped" to
"the first instance is expanded" (model 160 lost its MPPT data otherwise). The
original assertion bounded every register by the fixed block; this keeps an
equally strict bound for the new contract: the map ends exactly where the first
instance ends, so a later instance (whose count is a run-time value) is never
mapped.
"""

from __future__ import annotations

import pytest

from tests.unit.modbus._sunspec_support import (
    expected_map_addr,
    fixed_length,
    load_fixture,
    reg_at,
    reg_width,
)
from tests.unit.modbus.test_convert_maps import _convert_fixture


def _first_instance_len(group):
    total = sum(p["size"] for p in group.get("points", []))
    for sub in group.get("groups", []):
        total += _first_instance_len(sub)
        if "count" in sub:
            break
    return total


def _repeating(model):
    return next(g for g in model["group"].get("groups", []) if "count" in g)


@pytest.mark.parametrize("mid", [160, 126, 63001])
def test_map_ends_with_first_repeating_instance(mid):
    m = _convert_fixture(mid, [])
    model = load_fixture(mid)
    start = expected_map_addr(mid, fixed_length(model))
    end = start + _first_instance_len(_repeating(model))
    spans = [(r["address"], r["address"] + reg_width(r)) for r in m["registers"].values()]
    assert max(e for _, e in spans) == end, mid
    assert reg_at(m, start) is not None, mid
    assert all(s < end for s, _ in spans), mid


def test_model_160_second_instance_not_mapped():
    m = _convert_fixture(160, [])
    model = load_fixture(160)
    start = expected_map_addr(160, fixed_length(model))
    second = start + _first_instance_len(_repeating(model))
    assert reg_at(m, second) is None
