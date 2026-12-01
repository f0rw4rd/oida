"""Contract tests for the generated SunSpec register maps and their derived tables.

Pure introspection of committed artifacts (no network, nothing from ref/):

- register_maps/sunspec/ holds exactly one generated map per upstream model
  of the pinned sunspec/models revision, each stamped with that revision;
- SUNSPEC_MODEL_NAMES is derived from those maps (plus a ratcheted supplement);
- SUNSPEC_CRITICAL_CONTROLS still covers the same (model, offset) registers
  as the old hand-written table;
- the vendored fixtures' manifest and the committed maps agree on the sha.

Pinned interfaces (see tests/fixtures/sunspec_models/README.md):
- ``sunspec_constants.load_sunspec_model_names(maps_dir=None) -> Dict[int, str]``
  strict loader (ValueError on an unreadable, corrupt or empty map set); the
  name of a model is the ``model`` field of its map (upstream group label).
- ``sunspec_constants.SUNSPEC_MODEL_NAMES_SUPPLEMENT`` ids upstream lacks.
"""

import ast
import json
import re
import shutil
from pathlib import Path

import pytest

from tests.service_gate import require_import

require_import("pymodbus", reason="pymodbus library not installed")

from oida.protocols.modbus import convert_maps
from oida.protocols.modbus.decoder import MapNameResolver, list_register_maps, load_register_map
from oida.protocols.modbus.mixins import sunspec_constants
from oida.protocols.modbus.mixins.sunspec import _load_sunspec_maps
from oida.protocols.modbus.validate_maps import validate_all_maps, validate_register_map
from tests.unit.modbus._sunspec_support import (
    FIXTURE_DIR,
    MAPS_DIR,
    OLD_MAP_FILENAMES,
    PINNED_SHA,
    REPO_ROOT,
    load_legacy,
    load_manifest,
    name_at,
    reg_at,
)

REGISTER_MAPS = MAPS_DIR.parent
_MAP_NAME = re.compile(r"^sunspec-(\d+)\.json$")

# Old ids that upstream lacks (vendor / test ids): the supplement, pinned.
EXPECTED_SUPPLEMENT_IDS = frozenset({64110})

# (model, old name) -> name under the upstream-derived rule. Both directions
# are ratcheted: an entry whose old name now equals the new one fails.
CONTROL_RENAMES = {
    (123, "var_pct_ena"): "v_ar_pct_ena",
    (123, "var_w_max_pct"): "v_ar_w_max_pct",
    (123, "var_max_pct"): "v_ar_max_pct",
    (123, "var_aval_pct"): "v_ar_aval_pct",
    (124, "wcha_max"): "w_cha_max",
    (124, "vacha_max"): "va_cha_max",
    (802, "soc_rsv_min"): "so_c_rsv_min",
}

# Model 121 had no hand-written map; its old control names are checked against
# the upstream offsets (WMax, VRef, VRefOfs). Old names that never matched an
# upstream offset would be listed here with the reason (none do).
MODEL_121_OFFSETS = {"w_max": 2, "v_ref": 3, "v_ref_ofs": 4}
UNMATCHED_OLD_NAMES: dict = {}


def _committed():
    return sorted(MAPS_DIR.glob("*.json"))


def _upstream_ids():
    return set(load_manifest()["upstream_model_ids"])


# ---------------------------------------------------------------------------
# AC8: committed maps
# ---------------------------------------------------------------------------


def test_committed_maps_112_stamped_validated_and_drift_free(tmp_path):
    files = _committed()
    assert {p.name for p in files}.isdisjoint(OLD_MAP_FILENAMES), "old hand-written maps remain"
    ids = {}
    for path in files:
        match = _MAP_NAME.match(path.name)
        assert match, f"unexpected file name {path.name}"
        data = json.loads(path.read_text())
        assert data["sunspec_model_id"] == int(match.group(1)), path.name
        assert data["sunspec_models_revision"] == PINNED_SHA, path.name
        assert data["standard"] == "sunspec"
        ids[int(match.group(1))] = data
    assert len(files) == 112
    assert set(ids) == _upstream_ids()

    results = validate_all_maps(MAPS_DIR)
    assert len(results) == 112
    for res in results:
        assert not res.errors, (res.path.name, res.errors)
        assert not [w for w in res.warnings if "top-level" in w.lower()], res.path.name

    loaded = _load_sunspec_maps()
    assert set(loaded) == _upstream_ids()

    # drift: regenerate the fixture subset offline and compare bytes
    out = tmp_path / "regen"
    success, total = convert_maps.convert_directory(FIXTURE_DIR, out, "sunspec")
    fixture_ids = {int(re.search(r"model_(\d+)", n).group(1)) for n in load_manifest()["fixtures"]}
    assert (success, total) == (len(fixture_ids), len(fixture_ids))
    for mid in sorted(fixture_ids):
        name = f"sunspec-{mid}.json"
        assert (out / "sunspec" / name).read_bytes() == (MAPS_DIR / name).read_bytes(), name


def test_generated_maps_resolve_and_ship():
    one = MapNameResolver("sunspec/sunspec-1")
    assert one.map_data["sunspec_model_id"] == 1
    assert MapNameResolver("sunspec/sunspec-103").map_data["sunspec_model_id"] == 103
    assert load_register_map("sunspec/sunspec-10")["sunspec_model_id"] == 10
    listed = [m for m in list_register_maps() if "sunspec" in Path(m["path"]).parts]
    assert len({Path(m["path"]).name for m in listed}) >= 112
    for entry in listed:
        assert load_register_map(entry["path"]) is not None, entry["name"]
    pyproject = (REPO_ROOT / "pyproject.toml").read_text()
    assert "protocols/modbus/register_maps/**/*.json" in pyproject


# ---------------------------------------------------------------------------
# AC9: model names
# ---------------------------------------------------------------------------


def test_model_names_derived_and_supplement_ratcheted(tmp_path):
    names = sunspec_constants.SUNSPEC_MODEL_NAMES
    supplement = sunspec_constants.SUNSPEC_MODEL_NAMES_SUPPLEMENT
    upstream = _upstream_ids()

    assert set(supplement) == EXPECTED_SUPPLEMENT_IDS
    assert not set(supplement) & upstream, "supplement duplicates an upstream id"
    assert set(names) == upstream | set(supplement)

    legacy_ids = set(load_legacy()["model_name_ids"])
    assert legacy_ids <= set(names)
    assert names[1] == "Common"
    wanted = set(range(701, 716)) | set(range(64410, 64416))
    wanted |= {i for i in upstream if 64101 <= i <= 64120}
    wanted |= {1, 103, 124, 802}
    assert wanted <= set(names)
    for mid, name in names.items():
        assert isinstance(name, str) and name.strip(), mid
    assert names.get(63999, "Unknown") == "Unknown"
    assert names.get(64999, "Unknown") == "Unknown"

    # derived from the maps' data: the model field of each generated map
    maps = _load_sunspec_maps()
    for mid in sorted(upstream):
        assert names[mid] == maps[mid]["model"], mid

    # no hand-typed table: SUNSPEC_MODEL_NAMES is not a big dict literal
    tree = ast.parse(Path(sunspec_constants.__file__).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            assert len(node.keys) < 30, "large hand-typed dict literal in sunspec_constants"

    # strict loader: corrupt / empty sets raise instead of dropping models
    good = tmp_path / "good"
    good.mkdir()
    for mid in (1, 103):
        shutil.copy(MAPS_DIR / f"sunspec-{mid}.json", good)
    assert sunspec_constants.load_sunspec_model_names(good) == {
        1: names[1],
        103: names[103],
    }
    corrupt = tmp_path / "corrupt"
    shutil.copytree(good, corrupt)
    (corrupt / "sunspec-103.json").write_text("{ not json")
    with pytest.raises(ValueError):
        sunspec_constants.load_sunspec_model_names(corrupt)
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(ValueError):
        sunspec_constants.load_sunspec_model_names(empty)


# ---------------------------------------------------------------------------
# AC10: critical controls
# ---------------------------------------------------------------------------


def test_critical_controls_match_frozen_old_table_by_offset():
    legacy = load_legacy()
    old_table = {int(m): regs for m, regs in legacy["critical_controls"].items()}
    new_table = sunspec_constants.SUNSPEC_CRITICAL_CONTROLS
    assert set(new_table) == set(old_table) == {121, 123, 124, 802}
    maps = _load_sunspec_maps()

    for model, old_regs in old_table.items():
        reg_map = maps[model]
        old_addrs = set()
        new_addrs = set()
        for old_name, impact in old_regs.items():
            if model == 121:
                addr = MODEL_121_OFFSETS[old_name]
            else:
                addr = legacy["registers"][str(model)][old_name]["address"]
            old_addrs.add(addr)
            found = reg_at(reg_map, addr)
            assert found is not None, (model, old_name, addr)
            new_name, reg = found
            assert reg["access"] == "rw", (model, new_name)
            expected = CONTROL_RENAMES.get((model, old_name), old_name)
            assert new_name == expected, (model, old_name, new_name)
            assert new_table[model].get(new_name) == impact, (model, new_name)
            new_addrs.add(addr)
        table_addrs = {reg_map["registers"][n]["address"] for n in new_table[model]}
        assert table_addrs == old_addrs, f"model {model}: offsets changed"
        assert len(new_table[model]) == len(old_regs)

    # ratchet: an allowlisted rename must still be a rename
    for (model, old_name), new_name in CONTROL_RENAMES.items():
        assert old_name != new_name
        addr = legacy["registers"][str(model)][old_name]["address"]
        assert name_at(maps[model], addr) == new_name, "stale rename entry"
    for (model, old_name), reason in UNMATCHED_OLD_NAMES.items():
        assert reason
        assert old_name not in old_table.get(model, {}) or old_name in MODEL_121_OFFSETS
    # model 121 old names exist upstream under their snake_case form
    for name, addr in MODEL_121_OFFSETS.items():
        assert name_at(maps[121], addr) == name


# ---------------------------------------------------------------------------
# AC16: vendor maps stay intact (passes on the base as well)
# ---------------------------------------------------------------------------

# The vendor maps already carry an undeclared '_source_verified' key at the
# base commit; "unchanged" means no error beyond that known one.
_VENDOR_BASELINE_ERRORS = {
    "Non-standard top-level key '_source_verified' (move to 'extended_info' if custom)"
}


@pytest.mark.parametrize(
    "name",
    [
        "solar/sma-sunnyboy",
        "solar/fronius-gen24",
        "solar/fronius-symo-primo",
        "solar/solaredge-sunspec",
        "meters/accuenergy-acurev-1300",
    ],
)
def test_vendor_maps_unchanged_and_valid(name):
    loaded = load_register_map(name)
    assert loaded is not None
    path = REGISTER_MAPS / f"{name}.json"
    assert json.loads(path.read_text()) == loaded
    result = validate_register_map(path)
    new_errors = set(result.errors) - _VENDOR_BASELINE_ERRORS
    assert not new_errors, new_errors


# ---------------------------------------------------------------------------
# AC17: fixtures and manifest
# ---------------------------------------------------------------------------


def test_fixture_manifest_sha_matches_committed_maps():
    manifest = load_manifest()
    assert manifest["sha"] == PINNED_SHA
    assert PINNED_SHA in (FIXTURE_DIR / "README.md").read_text()
    stamped = {json.loads(p.read_text())["sunspec_models_revision"] for p in _committed()}
    assert stamped == {manifest["sha"]}

    needed = {1, 103, 113, 123, 124, 701}
    present = set()
    for name in manifest["fixtures"]:
        path = (FIXTURE_DIR / name).resolve()
        assert path.is_file(), name
        assert "ref" not in path.relative_to(REPO_ROOT).parts[:1]
        assert path.parent == FIXTURE_DIR.resolve()
        present.add(json.loads(path.read_text())["id"])
    assert needed <= present
    assert any(64000 <= i <= 64999 for i in present)
    kinds = {
        p["type"]
        for i in present
        for p in json.loads((FIXTURE_DIR / f"model_{i}.json").read_text())["group"]["points"]
    }
    assert {"eui48", "ipaddr", "count", "pad"} <= kinds
    assert len(manifest["upstream_model_ids"]) == 112
