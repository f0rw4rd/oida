"""
DNP3 Protocol Constants

Protocol-level constants, group names, device attribute definitions,
and quality flag decoding for DNP3 (IEEE 1815).
"""

from typing import Dict, List, Tuple

# DNP3 quality flag bits (IEEE 1815 / IEC 62351-5)
_FLAG_BITS: List[Tuple[int, str]] = [
    (0x01, "ON"),  # Online
    (0x02, "RST"),  # Restart
    (0x04, "CL"),  # Comm Lost
    (0x08, "RF"),  # Remote Forced
    (0x10, "LF"),  # Local Forced
    (0x20, "OR"),  # Over-Range (analog) / Chatter Filter (binary)
    (0x40, "RE"),  # Reference Error (analog) / Discontinuity (counter)
    (0x80, "ST"),  # State (binary value bit)
]


def _decode_flags(flags_val: int) -> str:
    """Decode DNP3 quality flags bitmask into abbreviated string."""
    parts = [abbr for mask, abbr in _FLAG_BITS if flags_val & mask]
    return ",".join(parts) if parts else "0"


# Group 0 device attribute variations (IEEE 1815, set 0), cross-checked
# against Wireshark's packet-dnp.c AL_OBJ_DA_* table. The point count and
# max index names are looked up by name in PollingMixin._enumerate_points.
KNOWN_ATTRIBUTES: Dict[int, str] = {
    196: "Configuration ID",
    197: "Configuration Version",
    198: "Configuration Build Date",
    199: "Configuration Last Change Date",
    200: "Configuration Signature",
    201: "Configuration Signature Algorithm",
    202: "Master Resource ID (mRID)",
    203: "Device Altitude",
    204: "Device Longitude",
    205: "Device Latitude",
    206: "User-Assigned Secondary Operator Name",
    207: "User-Assigned Primary Operator Name",
    208: "User-Assigned System Name",
    209: "Secure Authentication Version",
    210: "Number of Security Statistics per Association",
    211: "Support for User-Specific Attributes",
    212: "Number of Master-Defined Data Set Prototypes",
    213: "Number of Outstation-Defined Data Set Prototypes",
    214: "Number of Master-Defined Data Sets",
    215: "Number of Outstation-Defined Data Sets",
    216: "Max Binary Outputs per Request",
    217: "Local Timing Accuracy",
    218: "Duration of Timing Accuracy",
    219: "Support for Analog Output Events",
    220: "Max Analog Output Index",
    221: "Number of Analog Outputs",
    222: "Support for Binary Output Events",
    223: "Max Binary Output Index",
    224: "Number of Binary Outputs",
    225: "Support for Frozen Counter Events",
    226: "Support for Frozen Counters",
    227: "Support for Counter Events",
    228: "Max Counter Index",
    229: "Number of Counter Points",
    230: "Support for Frozen Analog Inputs",
    231: "Support for Analog Input Events",
    232: "Max Analog Input Index",
    233: "Number of Analog Inputs",
    234: "Support for Double-Bit BI Events",
    235: "Max Double-Bit BI Index",
    236: "Number of Double-Bit BIs",
    237: "Support for Binary Input Events",
    238: "Max Binary Input Index",
    239: "Number of Binary Inputs",
    240: "Max TX Fragment Size",
    241: "Max RX Fragment Size",
    242: "Software Version",
    243: "Hardware Version",
    244: "User-Assigned Owner Name",
    245: "User-Assigned Location",
    246: "User-Assigned ID Code",
    247: "User-Assigned Device Name",
    248: "Device Serial Number",
    249: "DNP Subset and Conformance",
    250: "Device Product Name and Model",
    252: "Device Manufacturer's Name",
    254: "All Attributes Request",
    255: "List of Attribute Variations",
}

DNP3_GROUP_NAMES: Dict[int, str] = {
    0: "Device Attributes",
    1: "Binary Input",
    2: "Binary Input Event",
    3: "Double-Bit Binary Input",
    4: "Double-Bit BI Event",
    10: "Binary Output Status",
    11: "Binary Output Event",
    12: "Binary Output Command",
    13: "BO Command Event",
    20: "Counter",
    21: "Frozen Counter",
    22: "Counter Event",
    23: "Frozen Counter Event",
    30: "Analog Input",
    31: "Frozen Analog Input",
    32: "Analog Input Event",
    33: "Frozen AI Event",
    34: "Analog Input Dead Band",
    40: "Analog Output Status",
    41: "Analog Output Block",
    42: "Analog Output Event",
    43: "AO Command Event",
    50: "Time and Date",
    51: "Time and Date CTO",
    52: "Time Delay",
    60: "Class Data",
    70: "File Control",
    80: "Internal Indications",
    102: "Unsigned Integer",
    110: "Octet String",
    111: "Octet String Event",
    112: "Virtual Terminal Output",
    113: "Virtual Terminal Event",
    120: "Authentication",
    121: "Security Statistics",
    122: "Security Statistic Event",
}

# Attributes shown by default, ordered by importance for security assessment.
# Configuration, capability and point count values (196-241) are hidden
# unless --dump-attrs.
# Each entry: (variation_number, short_display_label)
SECURITY_RELEVANT_ATTRS = (
    (252, "Vendor"),
    (250, "Product"),
    (248, "Serial Number"),
    (242, "Software Version"),
    (243, "Hardware Version"),
    (249, "Conformance"),
    (247, "Device Name"),
    (244, "Owner"),
    (245, "Location"),
    (246, "ID Code"),
)

# Set for fast membership checks
SECURITY_RELEVANT_ATTR_IDS = {var for var, _ in SECURITY_RELEVANT_ATTRS}

protocol_options = {
    "master-address": {
        "type": "int",
        "description": "Master DNP3 address",
        "required": False,
        "default": 1,
    },
    "outstation-address": {
        "type": "int",
        "description": "Outstation DNP3 address",
        "required": False,
        "default": 1024,
    },
    "read-class": {
        "type": "string",
        "description": "Class to read (0, 1, 2, 3, all)",
        "required": False,
        "default": "all",
    },
    "timeout": {
        "type": "int",
        "description": "Operation timeout in seconds",
        "required": False,
        "default": 10,
    },
}
