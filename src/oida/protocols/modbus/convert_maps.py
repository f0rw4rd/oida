#!/usr/bin/env python3
"""
Convert external Modbus register map formats to OIDA format.

Supported input formats:
- Solarman YAML (Home Assistant integration)
- Nymea JSON (nymea-plugins-modbus)
- mbmd Go meter definitions
- SunSpec model JSON (upstream sunspec/models json/model_<id>.json)

OIDA Format Specification:
{
  "vendor": "string",           # Required
  "model": "string",            # Required
  "description": "string",      # Optional
  "byte_order": "big|little",   # Default: "big"
  "word_order": "big|little",   # Default: "big"
  "registers": {
    "register_name": {
      "address": int,           # Required: 0-65535
      "type": "string",         # Required: u16, i16, u32, i32, f32, f64, str, etc.
      "access": "ro|rw|w",      # Default: "ro"
      "description": "string",  # Optional
      "unit": "string",         # Optional: V, A, W, kWh, °C, etc.
      "scale": float,           # Optional: default 1.0
      "function_code": int,     # Optional: default 3
      "enum": {}                # Optional: value-to-label mapping
    }
  }
}

Usage:
    python -m oida.protocols.modbus.convert_maps solarman /path/to/yaml_dir -o output_dir
    python -m oida.protocols.modbus.convert_maps nymea /path/to/json_dir -o output_dir
    python -m oida.protocols.modbus.convert_maps mbmd /path/to/mbmd -o output_dir
    python -m oida.protocols.modbus.convert_maps sunspec /path/to/models/json -o output_dir

SunSpec model JSON:
    Generation is an explicit developer step; nothing here touches the network
    and nothing in the scan path imports this module. Each model_<id>.json
    becomes <output>/sunspec/sunspec-<id>.json, stamped with the pinned upstream
    revision (SUNSPEC_MODELS_SHA). Addresses are header-inclusive (ID at 0,
    L at 1, data from 2; model 1 keeps the 'SunS' marker at 0-1 so its ID is at 2).
    The fixed block of a model is converted, plus the FIRST instance of a
    repeating group (a group with 'count' of 0, an integer above 1, or naming a
    count point), so per-module data (for example the MPPT inputs of model 160)
    is decoded for instance 0. Later instances get no fixed address: their count
    is a run-time value, and because nothing after a repeating group has a fixed
    offset, every later sibling group is skipped. When the repeating group is
    the last thing in the model (model 160's MPPT modules), its instances run
    back to back to the end of the model, so the map records it under
    'sunspec_repeating_group' (snake-cased key prefix, start address, instance
    length) and the runtime SunSpec walk expands instances 2..N from the
    model length L; its note reads "first instance mapped, later instances
    decoded from the model length". Any other repeating group (followed by
    something, or nested in another repeating group) is noted as "repeating
    group <name>: first instance expanded, rest not decoded", and skipped
    siblings as "group <name> skipped". Models whose
    length is variable (for example 701-715 and 64410-64415) still convert.
    Unmapped upstream point types raise ValueError and the model is reported as
    failed, never silently dropped. Access: R or absent -> 'r', RW -> 'rw',
    a lone W -> 'rw'. acc16/32/64 stay acc16/32/64 so a raw 0 reads as
    SunSpec's accumulator not-implemented value, eui48 (4 registers
    upstream) becomes sunspec_eui48, enum/bitfield points become unsigned integers.
"""

import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from oida.utils.ics_logger import get_module_logger
from oida.utils.lazy_import import lazy_import

logger = get_module_logger(__name__)

_yaml = lazy_import("yaml", "Modbus", install_hint="pip install oida-ics[modbus]")


# =============================================================================
# OIDA Type Mapping
# =============================================================================

# Solarman rule to OIDA type mapping
SOLARMAN_RULE_TO_TYPE = {
    1: "u16",  # Single unsigned 16-bit
    2: "i16",  # Signed 16-bit
    3: "u32",  # 32-bit big-endian
    4: "u32",  # 32-bit little-endian (word order differs)
    5: "str",  # Multi-register string
    6: "str",  # Single register string
    9: "u16",  # Time of use (BCD)
    10: "str",  # DateTime array
}

# Nymea type to OIDA type mapping
NYMEA_TYPE_MAP = {
    "float": "f32",
    "double": "f64",
    "uint16": "u16",
    "uint32": "u32",
    "uint64": "u64",
    "int16": "i16",
    "int32": "i32",
    "int64": "i64",
    "string": "str",
}

# Nymea register type to function code
NYMEA_REGTYPE_TO_FC = {
    "holdingRegister": 3,
    "inputRegister": 4,
    "coil": 1,
    "discreteInput": 2,
}


# =============================================================================
# Solarman YAML Converter
# =============================================================================


def convert_solarman_yaml(filepath: Path) -> Optional[Dict[str, Any]]:
    """
    Convert Solarman YAML inverter definition to OIDA format.

    Solarman format:
        parameters:
          - group: solar
            items:
              - name: "PV1 Power"
                uom: "W"
                scale: 1
                rule: 1
                registers: [0x00BA]
    """
    if not _yaml.is_available:
        logger.error("PyYAML required. Install with: pip install oida-ics[modbus]")
        return None

    try:
        with open(filepath) as f:
            data = _yaml.safe_load(f)
    except Exception as e:
        logger.error("Error parsing %s: %s", filepath.name, e)
        return None

    if not data or "parameters" not in data:
        return None

    # Extract vendor/model from filename (e.g., deye_hybrid.yaml -> Deye, Hybrid)
    stem = filepath.stem
    parts = stem.split("_", 1)
    vendor = parts[0].title()
    model = parts[1].replace("_", " ").title() if len(parts) > 1 else stem.title()

    # Determine word order from rule 4 usage (little-endian 32-bit)
    has_rule_4 = any(
        item.get("rule") == 4
        for group in data.get("parameters", [])
        for item in group.get("items", [])
    )

    oida_map = {
        "vendor": vendor,
        "model": model,
        "description": f"Imported from Home Assistant Solarman ({filepath.name})",
        "byte_order": "big",
        "word_order": "little" if has_rule_4 else "big",
        "source": f"home_assistant_solarman/{filepath.name}",
        "registers": {},
    }

    # Process parameter groups
    for group in data.get("parameters", []):
        for item in group.get("items", []):
            name = item.get("name", "")
            if not name:
                continue

            registers = item.get("registers", [])
            if not registers:
                continue

            # Get address from first register
            address = registers[0]
            if isinstance(address, str):
                address = int(address, 0)  # Handle hex strings like "0x00BA"

            # Determine type from rule
            rule = item.get("rule", 1)
            reg_type = SOLARMAN_RULE_TO_TYPE.get(rule, "u16")

            # Convert name to snake_case ID
            reg_id = re.sub(r"[^\w\s]", "", name.lower())
            reg_id = re.sub(r"\s+", "_", reg_id.strip())

            # Build register definition
            oida_reg = {
                "address": address,
                "type": reg_type,
                "access": "ro",
                "description": name,
            }

            # Add optional fields
            if item.get("uom"):
                oida_reg["unit"] = item["uom"]

            scale = item.get("scale", 1)
            if scale != 1:
                oida_reg["scale"] = scale

            # Handle offset (solarman subtracts offset, we store it for reference)
            if item.get("offset"):
                oida_reg["offset"] = -item["offset"]  # Negate for standard formula

            # Handle enumeration (lookup table)
            if item.get("isstr") and item.get("lookup"):
                oida_reg["enum"] = {str(entry["key"]): entry["value"] for entry in item["lookup"]}

            # Add function code if not default (3)
            # Solarman uses mb_functioncode in requests section
            # Default to holding registers (FC 3)

            oida_map["registers"][reg_id] = oida_reg

    return oida_map if oida_map["registers"] else None


# =============================================================================
# Nymea JSON Converter
# =============================================================================


def convert_nymea_json(filepath: Path) -> Optional[Dict[str, Any]]:
    """
    Convert nymea-plugins-modbus JSON to OIDA format.

    Nymea format:
        {
          "className": "Sdm630",
          "endianness": "BigEndian",
          "registers": [...],
          "blocks": [{"registers": [...]}]
        }
    """
    try:
        with open(filepath) as f:
            data = json.load(f)
    except Exception as e:
        logger.error("Error parsing %s: %s", filepath.name, e)
        return None

    class_name = data.get("className", filepath.stem)
    endianness = data.get("endianness", "BigEndian")

    # Determine byte/word order
    byte_order = "little" if endianness == "LittleEndian" else "big"
    word_order = byte_order  # Nymea doesn't distinguish

    oida_map = {
        "vendor": class_name,
        "model": class_name,
        "description": f"Imported from nymea-plugins-modbus ({filepath.parent.name})",
        "byte_order": byte_order,
        "word_order": word_order,
        "source": f"nymea-plugins-modbus/{filepath.parent.name}/{filepath.name}",
        "registers": {},
    }

    # Collect all registers from both top-level and blocks
    all_registers = list(data.get("registers", []))
    for block in data.get("blocks", []):
        all_registers.extend(block.get("registers", []))

    for reg in all_registers:
        reg_id = reg.get("id", "")
        if not reg_id:
            continue

        address = reg.get("address")
        if address is None or not isinstance(address, int):
            continue

        # Convert type
        size = reg.get("size", 1)
        nymea_type = reg.get("type", "uint16").lower()
        if nymea_type == "float":
            reg_type = "f32" if size == 2 else "f64"
        else:
            reg_type = NYMEA_TYPE_MAP.get(nymea_type, "u16")

        # Convert access
        access = reg.get("access", "RO").upper()
        oida_access = "rw" if access == "RW" else "ro"

        # Convert register type to function code
        reg_fc = NYMEA_REGTYPE_TO_FC.get(reg.get("registerType", "holdingRegister"), 3)

        oida_reg = {
            "address": address,
            "type": reg_type,
            "access": oida_access,
            "description": reg.get("description", ""),
        }

        if reg.get("unit"):
            oida_reg["unit"] = reg["unit"]

        if reg.get("scaleFactor") and reg["scaleFactor"] != 1:
            oida_reg["scale"] = reg["scaleFactor"]

        if reg_fc != 3:
            oida_reg["function_code"] = reg_fc

        oida_map["registers"][reg_id] = oida_reg

    # Process enums
    for enum in data.get("enums", []):
        enum_name = enum.get("name", "")
        if enum_name:
            # Store enums at top level for reference
            if "enums" not in oida_map:
                oida_map["enums"] = {}
            oida_map["enums"][enum_name] = {
                str(v["value"]): v["key"] for v in enum.get("values", [])
            }

    return oida_map if oida_map["registers"] else None


# =============================================================================
# mbmd Go Meter Converter
# =============================================================================


def convert_mbmd_go(filepath: Path) -> Optional[Dict[str, Any]]:
    """
    Convert an mbmd Go meter definition to OIDA format.

    mbmd format (Go source):
        Register("ABB", ...)
        opcodes: { Power: 0x5B14, // Total power }
    """
    try:
        content = filepath.read_text()
    except Exception as e:
        logger.error("Error reading %s: %s", filepath.name, e)
        return None

    # Extract meter name from Register() call
    name_match = re.search(r'Register\s*\(\s*"([^"]+)"', content)
    if not name_match:
        return None
    meter_name = name_match.group(1)

    # Extract description
    desc_match = re.search(r'func \([^)]+\) Description\(\) string \{\s*return "([^"]+)"', content)
    description = desc_match.group(1) if desc_match else meter_name

    # Extract opcodes (name: address, // comment)
    opcodes = {}
    opcode_pattern = re.compile(r"(\w+):\s*(0x[0-9A-Fa-f]+|\d+),?\s*//\s*(.+)?")
    for match in opcode_pattern.finditer(content):
        name = match.group(1)
        address = int(match.group(2), 0)  # Handles hex and decimal
        comment = match.group(3).strip() if match.group(3) else name
        opcodes[name] = {"address": address, "description": comment}

    if not opcodes:
        return None

    # Most meters read input registers (FC 4); holding registers if ReadHoldingReg present
    fc = 3 if "ReadHoldingReg" in content else 4

    oida_map = {
        "vendor": meter_name,
        "model": description,
        "description": f"Imported from mbmd ({filepath.stem})",
        "byte_order": "big",
        "word_order": "big",
        "source": f"mbmd/meters/rs485/{filepath.name}",
        "registers": {},
    }

    for name, info in opcodes.items():
        snake_name = re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()
        oida_map["registers"][snake_name] = {
            "address": info["address"],
            "type": "f32",  # Most meters use float32
            "access": "ro",
            "description": info["description"],
            "function_code": fc,
        }

    return oida_map if oida_map["registers"] else None


# =============================================================================
# SunSpec model JSON (upstream sunspec/models) -> OIDA
# =============================================================================

SUNSPEC_MODELS_SHA = "90b4a331dcca1d6eac69c1bead952fddcc5852e0"
SUNSPEC_MODELS_REPO = "https://github.com/sunspec/models"

# Closed mapping: upstream type -> (OIDA type, register width). 'string' is handled
# separately (type 'str', length = 2 * size). Unlisted types raise ValueError.
SUNSPEC_TYPE_MAP: Dict[str, Tuple[str, int]] = {
    "int16": ("i16", 1),
    "uint16": ("u16", 1),
    "int32": ("i32", 2),
    "uint32": ("u32", 2),
    "int64": ("i64", 4),
    "uint64": ("u64", 4),
    "float32": ("f32", 2),
    "acc16": ("acc16", 1),
    "acc32": ("acc32", 2),
    "acc64": ("acc64", 4),
    "enum16": ("u16", 1),
    "enum32": ("u32", 2),
    "bitfield16": ("u16", 1),
    "bitfield32": ("u32", 2),
    "bitfield64": ("u64", 4),
    "sunssf": ("i16", 1),
    "count": ("u16", 1),
    "pad": ("u16", 1),
    "raw16": ("u16", 1),
    "ipaddr": ("ipaddr", 2),
    "ipv6addr": ("ipv6addr", 8),
    # Upstream eui48 spans 4 registers (2 pad bytes + 6 address bytes), unlike
    # the decoder's 3-register eui48; sunspec_eui48 keeps the layout and still
    # decodes to a MAC string.
    "eui48": ("sunspec_eui48", 4),
}

_SUNSPEC_ACCESS = {"R": "r", "RW": "rw", "W": "rw"}


def sunspec_snake_case(name: str) -> str:
    """Map an upstream SunSpec point name to a snake_case register key.

    Deterministic, idempotent and never empty (A->a, AphA->aph_a,
    A_SF->a_sf, PPVphAB->pp_vph_ab).
    """
    text = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", str(name))
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", text).lower()
    text = re.sub(r"[^a-z0-9_]", "_", text)
    text = re.sub(r"_+", "_", text).strip("_")
    return text or "reg"


def _sunspec_group_is_repeating(group: Dict[str, Any]) -> bool:
    count = group.get("count")
    if count is None:
        return False
    if isinstance(count, int) and not isinstance(count, bool):
        return count != 1
    return True


class _SunSpecScope:
    """Points of one group (name -> (address, upstream type)) plus its parent."""

    def __init__(self, parent: Optional["_SunSpecScope"]):
        self.parent = parent
        self.points: Dict[str, Tuple[int, str]] = {}

    def lookup(self, name: str) -> Optional[Tuple[int, str]]:
        scope: Optional[_SunSpecScope] = self
        while scope is not None:
            if name in scope.points:
                return scope.points[name]
            scope = scope.parent
        return None


def convert_sunspec_model(filepath: Path, warnings: Optional[List[str]] = None) -> Dict[str, Any]:
    """Convert one upstream SunSpec model_<id>.json to an OIDA register map.

    Only the fixed block is converted (see module docstring). Raises ValueError
    for an unmapped point type or a malformed model; appends a string to
    ``warnings`` for each unresolvable scale factor.
    """
    if warnings is None:
        warnings = []
    with open(filepath, encoding="utf-8") as f:
        model = json.load(f)
    if not isinstance(model, dict) or not isinstance(model.get("group"), dict):
        raise ValueError(f"{filepath}: no top-level 'group'")
    root = model["group"]
    points = root.get("points")
    if (
        not isinstance(points, list)
        or len(points) < 2
        or points[0].get("name") != "ID"
        or points[1].get("name") != "L"
    ):
        raise ValueError(f"{filepath}: first two points must be ID and L")
    model_id = model.get("id", points[0].get("value"))
    if not isinstance(model_id, int) or isinstance(model_id, bool):
        raise ValueError(f"{filepath}: model id missing")

    shift = 2 if model_id == 1 else 0
    notes: List[str] = []
    registers: Dict[str, Dict[str, Any]] = {}
    # (register key, upstream sf, scope) resolved after the whole fixed block is laid out
    pending_sf: List[Tuple[str, Any, _SunSpecScope, str]] = []

    if shift:
        registers["sunspec_id"] = {
            "address": 0,
            "type": "u32",
            "access": "r",
            "description": "SunSpec ID marker (0x53756E53 = 'SunS')",
            "expected_value": "0x53756E53",
        }

    def unique(key: str) -> str:
        if key not in registers:
            return key
        n = 2
        while f"{key}_{n}" in registers:
            n += 1
        new = f"{key}_{n}"
        warnings.append(f"model {model_id}: duplicate register name {key}, using {new}")
        return new

    def emit_point(
        point: Dict[str, Any], offset: int, prefix: str, scope: _SunSpecScope, header: bool
    ) -> int:
        pname = point.get("name")
        ptype = point.get("type")
        if not isinstance(pname, str) or not pname:
            raise ValueError(f"model {model_id}: point without a name")
        size = point.get("size")
        if ptype == "string":
            if not isinstance(size, int) or size < 1:
                raise ValueError(f"model {model_id}: string {pname} without size")
            oida_type, width = "str", size
        elif ptype in SUNSPEC_TYPE_MAP:
            oida_type, width = SUNSPEC_TYPE_MAP[ptype]
        else:
            raise ValueError(f"model {model_id}: unmapped type {ptype!r} for point {pname}")
        if size is not None and size != width:
            raise ValueError(
                f"model {model_id}: point {pname} size {size} != {width} for type {ptype}"
            )
        address = offset + shift
        scope.points[pname] = (address, str(ptype))
        if header and pname == "ID":
            key = "model_id"
        elif header and pname == "L":
            key = "model_length"
        else:
            key = unique(sunspec_snake_case(prefix + pname))
        reg: Dict[str, Any] = {"address": address, "type": oida_type}
        if ptype == "string":
            reg["length"] = 2 * width
        access = point.get("access", "R")
        if access not in _SUNSPEC_ACCESS:
            raise ValueError(f"model {model_id}: point {pname} unknown access {access!r}")
        reg["access"] = _SUNSPEC_ACCESS[access]
        description = point.get("desc") or point.get("label")
        if description:
            reg["description"] = description
        if point.get("units"):
            reg["unit"] = point["units"]
        symbols = point.get("symbols")
        if isinstance(symbols, list) and symbols:
            table = {str(sym["value"]): sym["name"] for sym in symbols}
            if str(ptype).startswith("enum"):
                reg["enum"] = table
            elif str(ptype).startswith("bitfield"):
                reg["bits"] = table
        sf = point.get("sf")
        if sf is None:
            pass
        elif isinstance(sf, str):
            pending_sf.append((key, sf, scope, pname))
        elif isinstance(sf, int) and not isinstance(sf, bool):
            # Upstream schema bounds a literal sf to -10..10; outside it the
            # float would be inf/0.0 (and 'Infinity' is not valid JSON).
            if not -10 <= sf <= 10:
                raise ValueError(f"model {model_id}: point {pname} sf {sf} outside -10..10")
            reg["scale"] = float(f"1e{sf}")
        else:
            # A list, float or bool sf would otherwise be dropped silently and
            # the register decoded unscaled (wrong value, no warning).
            raise ValueError(f"model {model_id}: point {pname} unsupported sf {sf!r}")
        registers[key] = reg
        return width

    # The one repeating group that ends the model, if any: its instances follow
    # each other up to the end of the model, so the decoder can derive the
    # instance count from the model length L at run time.
    trailing: Dict[str, Any] = {}

    def drop_trailing() -> None:
        # Undo a group recorded as trailing that turns out not to end the
        # model: restore its note so the map does not promise a decode.
        if trailing:
            notes[trailing["note"]] = (
                f"repeating group {trailing['name']}: first instance expanded, rest not decoded"
            )
            trailing.clear()

    def walk(group: Dict[str, Any], offset: int, prefix: str, scope: _SunSpecScope, top: bool):
        """Lay out ``group``; returns (next offset, True while offsets stay known)."""
        for i, point in enumerate(group.get("points", [])):
            offset += emit_point(point, offset, prefix, scope, top and i < 2)
        subs = group.get("groups", [])
        for idx, sub in enumerate(subs):
            sname = sub.get("name", f"group{idx}")
            if _sunspec_group_is_repeating(sub):
                later_subs = subs[idx + 1 :]
                gprefix = f"{prefix}{sname}_"
                note_idx = len(notes)
                notes.append(f"repeating group {sname}: first instance expanded, rest not decoded")
                end, known = walk(sub, offset, gprefix, _SunSpecScope(scope), False)
                if known and not later_subs and end > offset:
                    # Register keys are snake-cased, so the prefix the decoder
                    # strips must be too (IV_ -> iv_).
                    trailing.update(
                        {
                            "name": sname,
                            "prefix": sunspec_snake_case(gprefix) + "_",
                            "start": offset + shift,
                            "length": end - offset,
                            "note": note_idx,
                        }
                    )
                    notes[note_idx] = (
                        f"repeating group {sname}: first instance mapped, later instances "
                        "decoded from the model length"
                    )
                else:
                    # A repeating group nested in this one interleaves with this
                    # group's instances, so it is not the model's tail either.
                    drop_trailing()
                for later in later_subs:
                    notes.append(
                        f"group {later.get('name', '?')} skipped (follows repeating group {sname})"
                    )
                return offset, False
            child = _SunSpecScope(scope)
            offset, known = walk(sub, offset, f"{prefix}{sname}_", child, False)
            if not known:
                later_subs = subs[idx + 1 :]
                if later_subs:
                    # Something follows the repeating group: its instances do not
                    # run to the end of the model, so L cannot give their count.
                    drop_trailing()
                for later in later_subs:
                    notes.append(
                        f"group {later.get('name', '?')} skipped (offset unknown after {sname})"
                    )
                return offset, False
        return offset, True

    root_scope = _SunSpecScope(None)
    walk(root, 0, "", root_scope, True)

    for key, sf_name, scope, pname in pending_sf:
        target = scope.lookup(sf_name)
        if target is None or target[1] != "sunssf":
            reason = "does not exist" if target is None else "is not a sunssf point"
            warnings.append(f"model {model_id}: sf {sf_name} for {pname} {reason}")
            notes.append(f"sf {sf_name} unresolved for {pname}")
            continue
        registers[key]["scale_factor_register"] = target[0]

    label = root.get("label") or root.get("desc") or f"Model {model_id}"
    header_note = (
        f"Generated from upstream sunspec/models json at {SUNSPEC_MODELS_SHA}; "
        "fixed block plus the first instance of each repeating group"
    )
    result: Dict[str, Any] = {
        "vendor": "SunSpec",
        "model": label,
        "sunspec_model_name": label,
        "standard": "sunspec",
        "sunspec_model_id": model_id,
        "base_address": 40000,
        "source": f"{SUNSPEC_MODELS_REPO}/blob/{SUNSPEC_MODELS_SHA}/json/model_{model_id}.json",
        "sunspec_models_revision": SUNSPEC_MODELS_SHA,
        "notes": "; ".join([header_note, *notes]),
        "registers": registers,
    }
    if trailing:
        result["sunspec_repeating_group"] = {k: v for k, v in trailing.items() if k != "note"}
    return result


# =============================================================================
# Batch Conversion
# =============================================================================


def convert_directory(source_dir: Path, output_dir: Path, fmt: str) -> Tuple[int, int]:
    """
    Convert all files in a directory.

    Returns:
        Tuple of (success_count, total_count)
    """
    success = 0
    total = 0

    if fmt == "solarman":
        # Find solarman inverter definitions
        yaml_dir = source_dir / "custom_components" / "solarman" / "inverter_definitions"
        if not yaml_dir.exists():
            yaml_dir = source_dir  # Direct path to YAML files

        for yaml_file in sorted(yaml_dir.glob("*.yaml")):
            if yaml_file.name == "services.yaml":
                continue

            total += 1
            logger.info("Converting: %s", yaml_file.name)

            try:
                oida_map = convert_solarman_yaml(yaml_file)
            except Exception as exc:  # one malformed source file must not abort the batch
                logger.error("  Failed %s: %s", yaml_file.name, exc)
                continue
            if not oida_map:
                logger.info("  Skipped (no registers)")
                continue

            # Output to solar subdirectory
            out_path = output_dir / "solar" / f"solarman-{yaml_file.stem}.json"
            out_path.parent.mkdir(parents=True, exist_ok=True)

            with open(out_path, "w") as f:
                json.dump(oida_map, f, indent=2)
                f.write("\n")

            logger.info(
                "  -> %s (%d registers)",
                out_path.relative_to(output_dir),
                len(oida_map["registers"]),
            )
            success += 1

    elif fmt == "nymea":
        for json_file in sorted(source_dir.rglob("*-registers.json")):
            total += 1
            logger.info("Converting: %s", json_file.relative_to(source_dir))

            try:
                oida_map = convert_nymea_json(json_file)
            except Exception as exc:  # one malformed source file must not abort the batch
                logger.error("  Failed %s: %s", json_file.name, exc)
                continue
            if not oida_map:
                logger.info("  Skipped (no registers)")
                continue

            # Determine output subdirectory based on device type
            parent = json_file.parent.name
            if parent in ("sma", "solax", "sungrow", "kostal", "huawei", "wattsonic"):
                subdir = "solar"
            elif parent in (
                "amperfied",
                "mennekes",
                "vestel",
                "webasto",
                "schrack",
                "pcelectric",
                "phoenixconnect",
            ):
                subdir = "evchargers"
            elif parent in ("alphainnotec", "idm", "stiebeleltron"):
                subdir = "heatpumps"
            elif parent in ("bgetech", "inepro"):
                subdir = "meters"
            else:
                subdir = "misc"

            out_name = f"{parent}-{json_file.stem.replace('-registers', '')}.json"
            out_path = output_dir / subdir / out_name
            out_path.parent.mkdir(parents=True, exist_ok=True)

            with open(out_path, "w") as f:
                json.dump(oida_map, f, indent=2)
                f.write("\n")

            logger.info(
                "  -> %s (%d registers)",
                out_path.relative_to(output_dir),
                len(oida_map["registers"]),
            )
            success += 1

    elif fmt == "mbmd":
        meters_dir = source_dir / "meters" / "rs485"
        if not meters_dir.exists():
            meters_dir = source_dir  # Direct path to .go files

        skip = {"registry.go", "rs485.go", "producer.go", "transform.go"}
        for go_file in sorted(meters_dir.glob("*.go")):
            if go_file.name in skip:
                continue

            total += 1
            logger.info("Converting: %s", go_file.name)

            try:
                oida_map = convert_mbmd_go(go_file)
            except Exception as exc:  # one malformed source file must not abort the batch
                logger.error("  Failed %s: %s", go_file.name, exc)
                continue
            if not oida_map:
                logger.info("  Skipped (no registers)")
                continue

            out_path = output_dir / "meters" / f"mbmd-{go_file.stem}.json"
            out_path.parent.mkdir(parents=True, exist_ok=True)

            with open(out_path, "w") as f:
                json.dump(oida_map, f, indent=2)
                f.write("\n")

            logger.info(
                "  -> %s (%d registers)",
                out_path.relative_to(output_dir),
                len(oida_map["registers"]),
            )
            success += 1

    elif fmt == "sunspec":
        for model_file in sorted(source_dir.glob("model_*.json")):
            total += 1
            logger.info("Converting: %s", model_file.name)
            warns: List[str] = []
            try:
                oida_map = convert_sunspec_model(model_file, warns)
            except Exception as exc:  # one malformed source file must not abort the batch
                logger.error("  Failed %s: %s", model_file.name, exc)
                continue
            for warn in warns:
                logger.warning("  %s", warn)

            out_path = output_dir / "sunspec" / f"sunspec-{oida_map['sunspec_model_id']}.json"
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(oida_map, f, indent=2)
                f.write("\n")
            logger.info(
                "  -> %s (%d registers)",
                out_path.relative_to(output_dir),
                len(oida_map["registers"]),
            )
            success += 1

    return success, total


# =============================================================================
# CLI
# =============================================================================


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Convert external Modbus register maps to OIDA format",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Convert Solarman YAML files
  python -m oida.protocols.modbus.convert_maps solarman /tmp/home_assistant_solarman

  # Convert Nymea JSON files
  python -m oida.protocols.modbus.convert_maps nymea /tmp/nymea-plugins-modbus

  # Convert mbmd Go meter definitions
  python -m oida.protocols.modbus.convert_maps mbmd /tmp/mbmd

  # Convert upstream SunSpec model JSON (sunspec/models json/ directory)
  python -m oida.protocols.modbus.convert_maps sunspec /tmp/models/json

  # Custom output directory
  python -m oida.protocols.modbus.convert_maps solarman /tmp/solarman -o ./my-maps
        """,
    )
    parser.add_argument(
        "format",
        choices=["solarman", "nymea", "mbmd", "sunspec"],
        help="Input format to convert from",
    )
    parser.add_argument(
        "source", type=Path, help="Source directory containing register definitions"
    )
    parser.add_argument(
        "-o", "--output", type=Path, help="Output directory (default: register_maps/)"
    )

    args = parser.parse_args()

    if not args.source.exists():
        logger.error("Source not found: %s", args.source)
        sys.exit(1)

    # Default output directory
    if args.output:
        output_dir = args.output
    else:
        output_dir = Path(__file__).parent / "register_maps"

    if args.format == "sunspec":
        if not args.source.is_dir() or not any(args.source.glob("model_*.json")):
            logger.error("No model_*.json files in %s", args.source)
            sys.exit(1)

    output_dir.mkdir(parents=True, exist_ok=True)

    logger.info("Format: %s", args.format)
    logger.info("Source: %s", args.source)
    logger.info("Output: %s", output_dir)

    success, total = convert_directory(args.source, output_dir, args.format)

    logger.info("Converted %d/%d files to %s", success, total, output_dir)

    logger.info("Running validation...")
    from oida.protocols.modbus.validate_maps import validate_all_maps, print_report

    results = validate_all_maps(output_dir)
    print_report(results, verbose=False)

    if success < total and args.format == "sunspec":
        logger.error("%d model(s) failed to convert", total - success)
        sys.exit(1)


if __name__ == "__main__":
    main()
