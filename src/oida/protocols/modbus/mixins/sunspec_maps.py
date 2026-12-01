"""
Loader for the packaged SunSpec register maps (stdlib only).

Maps live in ``register_maps/sunspec/sunspec-<id>.json`` and are indexed by
their ``sunspec_model_id``. Two modes:

- lenient (default): a file that fails to parse is logged at error level and
  skipped; a missing directory yields an empty dict. Used at scan time so one
  bad file never aborts a scan.
- strict: a missing directory, any unparsable file or a count that differs
  from ``EXPECTED_SUNSPEC_MODELS`` raises ``RuntimeError``. Used for derived
  constants so a corrupt install can never silently lose model names or
  critical controls (a false negative).
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Dict, Optional

logger = logging.getLogger(__name__)

# Upstream sunspec/models at the pinned revision ships 112 models.
EXPECTED_SUNSPEC_MODELS = 112

SUNSPEC_MAPS_DIR = Path(__file__).parent.parent / "register_maps" / "sunspec"

_CACHE: Dict[Path, Dict[int, dict]] = {}


def load_sunspec_maps(strict: bool = False, maps_dir: Optional[Path] = None) -> Dict[int, dict]:
    """Load all SunSpec register map JSON files, keyed by integer model ID."""
    directory = Path(maps_dir) if maps_dir is not None else SUNSPEC_MAPS_DIR
    cached = _CACHE.get(directory)
    if cached is not None:
        if strict and len(cached) != EXPECTED_SUNSPEC_MODELS:
            raise RuntimeError(
                f"SunSpec maps in {directory}: expected {EXPECTED_SUNSPEC_MODELS}, "
                f"found {len(cached)}"
            )
        return cached

    if not directory.is_dir():
        if strict:
            raise RuntimeError(f"SunSpec map directory missing: {directory}")
        return {}

    maps: Dict[int, dict] = {}
    failures = []
    for json_file in sorted(directory.glob("sunspec-*.json")):
        try:
            with open(json_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            model_id = data.get("sunspec_model_id")
            if model_id is None:
                continue
            # A non-integer id would be stored under a key no model lookup hits,
            # silently dropping the model while the count still looks right.
            if not isinstance(model_id, int) or isinstance(model_id, bool):
                raise ValueError(f"sunspec_model_id {model_id!r} is not an integer")
            if model_id in maps:
                raise ValueError(f"duplicate sunspec_model_id {model_id}")
            maps[model_id] = data
        except (ValueError, KeyError, AttributeError, TypeError, OSError) as e:
            # ValueError covers JSONDecodeError and UnicodeDecodeError.
            logger.error("Failed to load SunSpec map %s: %s", json_file.name, e)
            failures.append(json_file.name)

    if strict:
        if failures:
            raise RuntimeError(f"SunSpec maps failed to load: {', '.join(failures)}")
        if len(maps) != EXPECTED_SUNSPEC_MODELS:
            raise RuntimeError(
                f"SunSpec maps in {directory}: expected {EXPECTED_SUNSPEC_MODELS}, "
                f"found {len(maps)}"
            )
    if not failures:
        _CACHE[directory] = maps
    return maps
