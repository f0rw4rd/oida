"""
SunSpec protocol constants for the SunSpec discovery and security assessment mixin.

Contains model names, sentinel values, security-critical control register
definitions, and protocol markers used by SunSpecMixin.
"""

import json
from pathlib import Path
from typing import Dict, Optional

from oida.protocols.modbus.mixins.sunspec_maps import SUNSPEC_MAPS_DIR, load_sunspec_maps

# SunSpec magic marker: "SunS" = 0x53756E53
SUNSPEC_MARKER = 0x53756E53

# Well-known base addresses to probe (in priority order)
SUNSPEC_BASE_ADDRESSES = [40000, 0, 50000]

# End-of-model-chain sentinel
SUNSPEC_END_MODEL_ID = 0xFFFF

# SunSpec security models (Secure Dataset protocol)
SUNSPEC_SECURITY_MODELS = {3, 4, 5, 6, 7, 8, 9}

# Register names the security assessor looks up in decoded model results.
# Keys are roles, values are the register names in the model maps.
SUNSPEC_ASSESS_REGISTERS: Dict[str, str] = {
    "operating_state": "st",  # inverter models 101-113
    "ac_power": "w",  # inverter models 101-113
    "conn": "conn",  # model 123
    "set_op": "set_op",  # model 802
    "stor_ctl_mod": "stor_ctl_mod",  # model 124
    "loc_rem_ctl": "loc_rem_ctl",  # model 802
    "w_rtg": "w_rtg",  # model 120
}

# Security-critical control registers with direct operational impact on DER
# devices: {model: {header-inclusive register address: impact}}. Addresses are
# stable across the upstream-generated maps; the register names are resolved
# from the maps below so a regeneration cannot silently desync the table. All
# are "rw" control-class registers (access is read from the map at scan time).
SUNSPEC_CRITICAL_CONTROL_OFFSETS: Dict[int, Dict[int, str]] = {
    123: {
        4: "Connect/disconnect inverter from grid",
        5: "Active power curtailment (% of WMax)",
        9: "Enable/disable power limiting",
        10: "Output power factor setpoint",
        14: "Enable/disable PF control",
        22: "Enable/disable reactive power control",
        15: "Reactive power as % of WMax",
        16: "Reactive power as % of VArMax",
        17: "Reactive power as % of available",
    },
    124: {
        5: "Storage charge/discharge control mode",
        2: "Maximum charge power setpoint",
        12: "Discharge rate (% of max)",
        13: "Charge rate (% of max)",
        17: "Charging source (PV vs grid)",
        7: "Minimum reserve percentage",
        6: "Maximum charging VA",
    },
    121: {
        2: "Maximum active power setting",
        3: "Voltage reference setpoint",
        4: "Voltage reference offset",
    },
    802: {
        50: "Battery connect/disconnect command",
        51: "Set inverter state (stop/standby/start)",
        9: "Max operational reserve setpoint",
        10: "Min operational reserve setpoint",
        19: "Controller heartbeat",
        20: "Alarm reset",
    },
}


def _resolve_critical_controls(
    maps: Dict[int, dict],
) -> Dict[int, Dict[str, str]]:
    """Resolve the address-keyed control table to register names via the maps."""
    table: Dict[int, Dict[str, str]] = {}
    for model, offsets in SUNSPEC_CRITICAL_CONTROL_OFFSETS.items():
        by_addr = {
            reg.get("address"): (name, reg)
            for name, reg in maps.get(model, {}).get("registers", {}).items()
        }
        table[model] = {}
        for addr, impact in offsets.items():
            found = by_addr.get(addr)
            if found is None:
                raise RuntimeError(f"SunSpec model {model}: no register at offset {addr}")
            name, reg = found
            if reg.get("access") != "rw":
                raise RuntimeError(f"SunSpec model {model} register {name} is not rw")
            table[model][name] = impact
    return table


SUNSPEC_CRITICAL_CONTROLS: Dict[int, Dict[str, str]] = _resolve_critical_controls(
    load_sunspec_maps(strict=True)
)

# Inverter operating states indicating active production
SUNSPEC_ACTIVE_STATES = {4, 5}  # MPPT, THROTTLED

# Legal range of a sunssf scale-factor register per the SunSpec specification.
# The value is peer-supplied and used as an exponent (10 ** sf), so anything
# outside this range is treated as malformed rather than applied.
SUNSPEC_SF_MIN = -10
SUNSPEC_SF_MAX = 10

# SunSpec "Not Implemented" sentinel values by data type
SUNSPEC_NOT_IMPLEMENTED = {
    "u16": 0xFFFF,
    "i16": 0x8000,
    "u32": 0xFFFFFFFF,
    "i32": 0x80000000,
    "u64": 0xFFFFFFFFFFFFFFFF,
    "i64": 0x8000000000000000,
    "f32": float("nan"),
    "str": "",
    "sunssf": 0x8000,
    "acc16": 0x0000,
    "acc32": 0x00000000,
    "acc64": 0x0000000000000000,
}

# Model ids the upstream sunspec/models set lacks (vendor ids). Ratcheted by
# tests/contracts/test_sunspec_generated_maps.py.
SUNSPEC_MODEL_NAMES_SUPPLEMENT: Dict[int, str] = {
    64110: "SolarEdge Inverter",
}


def load_sunspec_model_names(maps_dir: Optional[Path] = None) -> Dict[int, str]:
    """Return {model id: name} from the generated maps' ``model`` field.

    Strict: a missing/empty directory, an unparsable map or a map without an
    integer ``sunspec_model_id`` or a non-empty ``model`` raises ValueError, so
    a corrupt install cannot silently produce an empty name table.
    """
    directory = Path(maps_dir) if maps_dir is not None else SUNSPEC_MAPS_DIR
    files = sorted(directory.glob("sunspec-*.json")) if directory.is_dir() else []
    if not files:
        raise ValueError(f"no SunSpec maps in {directory}")
    names: Dict[int, str] = {}
    for path in files:
        try:
            data = json.loads(path.read_text())
            model_id = data["sunspec_model_id"]
            name = data["model"]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise ValueError(f"unreadable SunSpec map {path.name}: {exc}") from exc
        if not isinstance(model_id, int) or not isinstance(name, str) or not name.strip():
            raise ValueError(f"invalid SunSpec map {path.name}")
        if model_id in names:
            raise ValueError(f"duplicate SunSpec model id {model_id} in {path.name}")
        names[model_id] = name
    return names


# Model names derived from the generated maps plus the vendor supplement.
SUNSPEC_MODEL_NAMES: Dict[int, str] = {
    **load_sunspec_model_names(),
    **SUNSPEC_MODEL_NAMES_SUPPLEMENT,
}
