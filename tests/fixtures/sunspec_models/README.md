# Vendored SunSpec model definitions (test fixtures)

Subset of `json/model_<id>.json` from https://github.com/sunspec/models,
pinned to commit:

    90b4a331dcca1d6eac69c1bead952fddcc5852e0

`manifest.json` records the same sha, the vendored files and the full list
of upstream model ids (112). Tests compare the manifest sha with the
`sunspec_models_revision` stamped in `register_maps/sunspec/*.json`.

`legacy_maps_frozen.json` is a frozen copy of the 11 hand-written maps, the
old `SUNSPEC_CRITICAL_CONTROLS` and the old `SUNSPEC_MODEL_NAMES` ids, taken
from the base commit before generation; the equivalence tests need it.

Files are byte-identical to upstream. Refresh deliberately (bump the sha in
the manifest, this README and the committed maps together); tests never use
the network.
