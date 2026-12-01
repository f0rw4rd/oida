"""Sparkplug B protobuf payload decoder (hand-rolled, no protobuf dep).

Sparkplug B payloads (spBv1.0/... MQTT topics) are protobuf-encoded per
the Eclipse Tahu ``sparkplug_b.proto``. This module decodes them straight
off the wire format - a small strict reader for the subset of the schema
that carries plant data:

  Payload{ timestamp=1(uvarint) metrics=2(repeated Metric) seq=3(uvarint)
           uuid=4(string) body=5(bytes) }
  Metric{ name=1(string) alias=2(uvarint) timestamp=3(uvarint)
          datatype=4(uvarint) is_historical=5 is_transient=6 is_null=7
          metadata=8 properties=9 int_value=10(uvarint) long_value=11
          float_value=12(4-byte) double_value=13(8-byte) boolean_value=14
          string_value=15 bytes_value=16 dataset_value=17 template_value=18 }

Signed integers travel two's-complement in the UNSIGNED protobuf fields
(Int8/16/32 in int_value, Int64 in long_value), so the raw wire value is
sign-reinterpreted at the metric's declared width. Metrics in NDATA/DDATA
messages may carry only an alias; the alias->name map is learned from a
prior NBIRTH/DBIRTH by the caller.

Everything is bounded: metric count, string length, nesting. A malformed
payload raises DecodeError - never a crash from hostile bytes.
"""

import struct
from typing import Any, Dict, List, Optional, Tuple

# Payload / Metric field numbers (sparkplug_b.proto).
_F_TIMESTAMP = 1
_F_METRICS = 2
_F_SEQ = 3
_F_UUID = 4

_F_NAME = 1
_F_ALIAS = 2
_F_M_TIMESTAMP = 3
_F_DATATYPE = 4
_F_IS_HISTORICAL = 5
_F_IS_TRANSIENT = 6
_F_IS_NULL = 7
_F_INT_VALUE = 10
_F_LONG_VALUE = 11
_F_FLOAT_VALUE = 12
_F_DOUBLE_VALUE = 13
_F_BOOLEAN_VALUE = 14
_F_STRING_VALUE = 15
_F_BYTES_VALUE = 16
_F_DATASET_VALUE = 17
_F_TEMPLATE_VALUE = 18

_WIRE_VARINT = 0
_WIRE_64BIT = 1
_WIRE_LEN = 2
_WIRE_32BIT = 5

# DataType enum (sparkplug_b.proto) -> name.
DATATYPE_NAMES: Dict[int, str] = {
    0: "Unknown",
    1: "Int8",
    2: "Int16",
    3: "Int32",
    4: "Int64",
    5: "UInt8",
    6: "UInt16",
    7: "UInt32",
    8: "UInt64",
    9: "Float",
    10: "Double",
    11: "Boolean",
    12: "String",
    13: "DateTime",
    14: "Text",
    15: "UUID",
    16: "DataSet",
    17: "Bytes",
    18: "File",
    19: "Template",
    20: "PropertySet",
    21: "PropertySetList",
}

# Signed DataType -> bit width for two's-complement reinterpretation.
_SIGNED_INT_BITS = {1: 8, 2: 16, 3: 32, 4: 64}

MAX_METRICS = 256
MAX_STRING = 512
MAX_BYTES_PREVIEW = 32


class DecodeError(ValueError):
    """Payload is not a decodable Sparkplug B protobuf."""


def _read_varint(buf: bytes, pos: int) -> Tuple[int, int]:
    """Read a base-128 varint; returns (value, new_pos)."""
    result = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise DecodeError("varint runs past end of payload")
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
        if shift > 63:
            raise DecodeError("varint too long")


def _read_tag(buf: bytes, pos: int) -> Tuple[int, int, int]:
    """Read a field tag; returns (field_number, wire_type, new_pos)."""
    key, pos = _read_varint(buf, pos)
    return key >> 3, key & 0x7, pos


def _skip_field(buf: bytes, pos: int, wire_type: int) -> int:
    """Skip an unhandled field; returns new pos."""
    if wire_type == _WIRE_VARINT:
        _, pos = _read_varint(buf, pos)
        return pos
    if wire_type == _WIRE_64BIT:
        if pos + 8 > len(buf):
            raise DecodeError("64-bit field runs past end")
        return pos + 8
    if wire_type == _WIRE_LEN:
        length, pos = _read_varint(buf, pos)
        if pos + length > len(buf):
            raise DecodeError("length-delimited field runs past end")
        return pos + length
    if wire_type == _WIRE_32BIT:
        if pos + 4 > len(buf):
            raise DecodeError("32-bit field runs past end")
        return pos + 4
    raise DecodeError(f"unsupported wire type {wire_type}")


def reinterpret_signed(raw: int, datatype: int) -> int:
    """Sign-reinterpret an unsigned wire integer at the declared width.

    Encoders differ in how much they mask (some mask negatives to the
    full 32-bit field, others to the type width), so mask down to the
    declared width first, then flip at/above the sign bit. Unsigned and
    unknown datatypes pass through unchanged.
    """
    bits = _SIGNED_INT_BITS.get(int(datatype))
    # Only wire integers are reinterpreted: a hostile metric can pair a signed
    # datatype with a string/bytes/float value field, which is not a number to
    # sign-flip (and int(nan)/int(inf) raise).
    if bits is None or isinstance(raw, bool) or not isinstance(raw, int):
        return raw
    raw = raw & ((1 << bits) - 1)
    if raw >= 1 << (bits - 1):
        raw -= 1 << bits
    return raw


def decode_payload(payload: bytes, alias_map: Optional[Dict[int, str]] = None) -> Dict[str, Any]:
    """Decode a Sparkplug B payload to a JSON-safe dict.

    ``alias_map`` (alias -> metric name, learned from a prior NBIRTH/DBIRTH)
    resolves alias-only NDATA/DDATA metrics. Raises DecodeError on
    malformed input; unknown fields are skipped per protobuf rules, so
    payload extensions still decode.
    """
    aliases = alias_map or {}
    out: Dict[str, Any] = {"timestamp": None, "seq": None, "uuid": "", "metrics": []}
    metrics: List[Dict[str, Any]] = []

    pos = 0
    while pos < len(payload):
        field, wire, pos = _read_tag(payload, pos)
        if field == _F_TIMESTAMP and wire == _WIRE_VARINT:
            out["timestamp"], pos = _read_varint(payload, pos)
        elif field == _F_SEQ and wire == _WIRE_VARINT:
            out["seq"], pos = _read_varint(payload, pos)
        elif field == _F_UUID and wire == _WIRE_LEN:
            length, pos = _read_varint(payload, pos)
            if pos + length > len(payload):
                raise DecodeError("uuid runs past end of payload")
            out["uuid"] = payload[pos : pos + length].decode("utf-8", "replace")[:MAX_STRING]
            pos += length
        elif field == _F_METRICS and wire == _WIRE_LEN:
            length, pos = _read_varint(payload, pos)
            if pos + length > len(payload):
                raise DecodeError("metric runs past end of payload")
            if len(metrics) < MAX_METRICS:
                try:
                    metrics.append(_decode_metric(payload[pos : pos + length], aliases))
                except (ValueError, TypeError, OverflowError) as e:
                    # Contract: hostile bytes raise DecodeError, nothing else.
                    raise DecodeError(f"malformed metric: {e}") from e
            pos += length
        else:
            pos = _skip_field(payload, pos, wire)

    out["metrics"] = metrics
    out["metric_count"] = len(metrics)
    return out


def learn_aliases(payload: bytes) -> Dict[int, str]:
    """Build alias -> name from a NBIRTH/DBIRTH payload's metrics."""
    aliases: Dict[int, str] = {}
    try:
        decoded = decode_payload(payload)
    except DecodeError:
        return aliases
    for m in decoded["metrics"]:
        if m.get("alias") is not None and m.get("name"):
            aliases[int(m["alias"])] = m["name"]
    return aliases


def _decode_metric(buf: bytes, aliases: Dict[int, str]) -> Dict[str, Any]:
    """Decode one Metric submessage to a JSON-safe dict."""
    metric: Dict[str, Any] = {
        "name": "",
        "alias": None,
        "timestamp": None,
        "datatype": None,
        "datatype_name": None,
        "value": None,
        "is_historical": False,
        "is_transient": False,
        "is_null": False,
    }
    raw_value: Any = None
    saw_value = False

    pos = 0
    while pos < len(buf):
        field, wire, pos = _read_tag(buf, pos)
        if field == _F_NAME and wire == _WIRE_LEN:
            length, pos = _read_varint(buf, pos)
            if pos + length > len(buf):
                raise DecodeError("name runs past end of metric")
            metric["name"] = buf[pos : pos + length].decode("utf-8", "replace")[:MAX_STRING]
            pos += length
        elif field == _F_ALIAS and wire == _WIRE_VARINT:
            metric["alias"], pos = _read_varint(buf, pos)
        elif field == _F_M_TIMESTAMP and wire == _WIRE_VARINT:
            metric["timestamp"], pos = _read_varint(buf, pos)
        elif field == _F_DATATYPE and wire == _WIRE_VARINT:
            metric["datatype"], pos = _read_varint(buf, pos)
        elif field in (_F_IS_HISTORICAL, _F_IS_TRANSIENT, _F_IS_NULL) and wire == _WIRE_VARINT:
            value, pos = _read_varint(buf, pos)
            key = {
                _F_IS_HISTORICAL: "is_historical",
                _F_IS_TRANSIENT: "is_transient",
                _F_IS_NULL: "is_null",
            }[field]
            metric[key] = bool(value)
        elif field in (_F_INT_VALUE, _F_LONG_VALUE, _F_BOOLEAN_VALUE) and wire == _WIRE_VARINT:
            raw_value, pos = _read_varint(buf, pos)
            saw_value = True
        elif field == _F_FLOAT_VALUE and wire == _WIRE_32BIT:
            if pos + 4 > len(buf):
                raise DecodeError("float runs past end")
            raw_value = struct.unpack("<f", buf[pos : pos + 4])[0]
            saw_value = True
            pos += 4
        elif field == _F_DOUBLE_VALUE and wire == _WIRE_64BIT:
            if pos + 8 > len(buf):
                raise DecodeError("double runs past end")
            raw_value = struct.unpack("<d", buf[pos : pos + 8])[0]
            saw_value = True
            pos += 8
        elif field == _F_STRING_VALUE and wire == _WIRE_LEN:
            length, pos = _read_varint(buf, pos)
            if pos + length > len(buf):
                raise DecodeError("string value runs past end of metric")
            raw_value = buf[pos : pos + length].decode("utf-8", "replace")[:MAX_STRING]
            saw_value = True
            pos += length
        elif field == _F_BYTES_VALUE and wire == _WIRE_LEN:
            length, pos = _read_varint(buf, pos)
            if pos + length > len(buf):
                raise DecodeError("bytes value runs past end of metric")
            raw_value = {
                "bytes": length,
                "hex_preview": buf[pos : pos + length][:MAX_BYTES_PREVIEW].hex(),
            }
            saw_value = True
            pos += length
        elif field in (_F_DATASET_VALUE, _F_TEMPLATE_VALUE) and wire == _WIRE_LEN:
            # Complex containers: decode shallowly - length + type only.
            # The label keys off the FIELD (17/18), not a datatype id, so
            # DATATYPE_NAMES (id -> name) must not be indexed with it.
            length, pos = _read_varint(buf, pos)
            if pos + length > len(buf):
                raise DecodeError("complex value runs past end of metric")
            raw_value = {"complex": "DataSet" if field == _F_DATASET_VALUE else "Template"}
            saw_value = True
            pos += length
        else:
            pos = _skip_field(buf, pos, wire)

    datatype = metric["datatype"]
    metric["datatype_name"] = (
        DATATYPE_NAMES.get(datatype, str(datatype)) if datatype is not None else None
    )

    # Alias-only metric (NDATA/DDATA): resolve the name from the birth map.
    if not metric["name"] and metric["alias"] is not None:
        metric["name"] = aliases.get(int(metric["alias"]), "")

    if saw_value:
        if datatype in _SIGNED_INT_BITS:
            metric["value"] = reinterpret_signed(raw_value, datatype)
        elif datatype == 11:  # Boolean
            metric["value"] = bool(raw_value)
        else:
            metric["value"] = raw_value
    return metric
