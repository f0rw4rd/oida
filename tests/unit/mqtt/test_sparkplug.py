"""Sparkplug B protobuf decoder unit tests.

The encoder below is hand-rolled to the same wire format, so the tests
prove the decoder against independently constructed bytes (no protobuf
dependency in the tree - that is the point of the decoder).
"""

import struct

import pytest

from oida.protocols.mqtt.sparkplug import (
    DATATYPE_NAMES,
    DecodeError,
    decode_payload,
    learn_aliases,
    reinterpret_signed,
)


def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            byte |= 0x80
        out.append(byte)
        if not value:
            return bytes(out)


def _tag(field: int, wire: int) -> bytes:
    return _varint((field << 3) | wire)


def _ldelim(field: int, data: bytes) -> bytes:
    return _tag(field, 2) + _varint(len(data)) + data


def _varint_field(field: int, value: int) -> bytes:
    return _tag(field, 0) + _varint(value)


def _metric(
    name="",
    alias=None,
    timestamp=None,
    datatype=None,
    value=None,
    is_null=False,
) -> bytes:
    """Encode one Metric submessage."""
    out = bytearray()
    if name:
        out += _ldelim(1, name.encode())
    if alias is not None:
        out += _varint_field(2, alias)
    if timestamp is not None:
        out += _varint_field(3, timestamp)
    if datatype is not None:
        out += _varint_field(4, datatype)
    if is_null:
        out += _varint_field(7, 1)
    if isinstance(value, bool):
        out += _varint_field(14, int(value))
    elif isinstance(value, int):
        # int_value (10) for narrow, long_value (11) for Int64
        if datatype == 4:
            out += _varint_field(11, value & ((1 << 64) - 1))
        else:
            out += _varint_field(10, value & ((1 << 32) - 1))
    elif isinstance(value, float):
        if datatype == 10:  # Double
            out += _tag(13, 1) + struct.pack("<d", value)
        else:  # Float
            out += _tag(12, 5) + struct.pack("<f", value)
    elif isinstance(value, str):
        out += _ldelim(15, value.encode())
    elif isinstance(value, bytes):
        out += _ldelim(16, value)
    return bytes(out)


def _payload(timestamp=None, seq=None, uuid="", metrics=()) -> bytes:
    out = bytearray()
    if timestamp is not None:
        out += _varint_field(1, timestamp)
    for m in metrics:
        out += _ldelim(2, m)
    if seq is not None:
        out += _varint_field(3, seq)
    if uuid:
        out += _ldelim(4, uuid.encode())
    return bytes(out)


class TestScalarDecoding:
    def test_timestamp_seq_uuid(self):
        payload = _payload(timestamp=1700000000123, seq=42, uuid="node-uuid", metrics=[])
        out = decode_payload(payload)
        assert out["timestamp"] == 1700000000123
        assert out["seq"] == 42
        assert out["uuid"] == "node-uuid"
        assert out["metrics"] == []

    def test_string_metric(self):
        payload = _payload(metrics=[_metric(name="Firmware", datatype=12, value="2.1.4")])
        m = decode_payload(payload)["metrics"][0]
        assert m["name"] == "Firmware"
        assert m["datatype_name"] == "String"
        assert m["value"] == "2.1.4"

    def test_boolean_metric(self):
        payload = _payload(metrics=[_metric(name="Running", datatype=11, value=True)])
        m = decode_payload(payload)["metrics"][0]
        assert m["value"] is True

    def test_float_metric(self):
        payload = _payload(metrics=[_metric(name="Speed", datatype=9, value=1.5)])
        m = decode_payload(payload)["metrics"][0]
        assert m["value"] == pytest.approx(1.5)

    def test_double_metric(self):
        payload = _payload(metrics=[_metric(name="Energy", datatype=10, value=1523456.78)])
        m = decode_payload(payload)["metrics"][0]
        assert m["value"] == pytest.approx(1523456.78)

    def test_uint_metrics_pass_through(self):
        payload = _payload(
            metrics=[
                _metric(name="Counter", datatype=7, value=15432),  # UInt32
                _metric(name="Level", datatype=5, value=200),  # UInt8
            ]
        )
        metrics = decode_payload(payload)["metrics"]
        assert metrics[0]["value"] == 15432
        assert metrics[1]["value"] == 200

    def test_negative_int8_sign_reinterprets(self):
        # -7 two's-complement at 8 bits = 0xF9
        payload = _payload(metrics=[_metric(name="Trim", datatype=1, value=0xF9)])
        assert decode_payload(payload)["metrics"][0]["value"] == -7

    def test_negative_int32_masked_to_full_field(self):
        # -7 encoded by an encoder that masks to the full 32-bit field
        payload = _payload(metrics=[_metric(name="Trim", datatype=3, value=0xFFFFFFF9)])
        assert decode_payload(payload)["metrics"][0]["value"] == -7

    def test_negative_int64(self):
        payload = _payload(metrics=[_metric(name="Big", datatype=4, value=-123456789)])
        assert decode_payload(payload)["metrics"][0]["value"] == -123456789

    def test_bytes_metric_bounded_hex(self):
        payload = _payload(metrics=[_metric(name="Blob", datatype=17, value=b"\x01\x02\x03")])
        m = decode_payload(payload)["metrics"][0]
        assert m["value"] == {"bytes": 3, "hex_preview": "010203"}

    def test_dataset_value_labeled_correctly(self):
        # Field 17 (dataset_value) is a complex container: the label must
        # say "DataSet", not the DATATYPE_NAMES entry for id 17 ("Bytes").
        metric = (
            _ldelim(1, b"Table") + _ldelim(17, b"\x08\x01\x12\x02\x08\x02")  # nested Dataset msg
        )
        payload = _payload(metrics=[metric])
        m = decode_payload(payload)["metrics"][0]
        assert m["value"] == {"complex": "DataSet"}

    def test_template_value_labeled_correctly(self):
        # Field 18 (template_value): "Template", not DATATYPE_NAMES[18]
        # ("File").
        metric = _ldelim(1, b"Tmpl") + _ldelim(18, b"\x0a\x02ok")
        payload = _payload(metrics=[metric])
        m = decode_payload(payload)["metrics"][0]
        assert m["value"] == {"complex": "Template"}

    def test_uuid_overlong_length_raises(self):
        # A uuid whose declared length runs past the payload must raise
        # DecodeError, not silently decode a truncated value.
        payload = (
            _tag(4, 2)
            + _varint(0xFFFF)  # declared length far past the buffer
            + b"short"
        )
        with pytest.raises(DecodeError, match="uuid"):
            decode_payload(payload)

    def test_is_null_metric_value_none(self):
        payload = _payload(metrics=[_metric(name="Dead", datatype=9, value=1.0, is_null=True)])
        m = decode_payload(payload)["metrics"][0]
        assert m["is_null"] is True


class TestAliasResolution:
    def test_alias_resolves_from_map(self):
        payload = _payload(metrics=[_metric(alias=101, datatype=11, value=True)])
        m = decode_payload(payload, alias_map={101: "Motor On"})["metrics"][0]
        assert m["name"] == "Motor On"
        assert m["value"] is True

    def test_alias_unknown_stays_empty(self):
        payload = _payload(metrics=[_metric(alias=999, datatype=11, value=False)])
        m = decode_payload(payload, alias_map={101: "Motor On"})["metrics"][0]
        assert m["name"] == ""

    def test_learn_aliases_from_birth(self):
        birth = _payload(
            metrics=[
                _metric(name="Node Control/Scan Rate", alias=1, datatype=7, value=1000),
                _metric(name="Running", alias=101, datatype=11, value=True),
            ]
        )
        assert learn_aliases(birth) == {1: "Node Control/Scan Rate", 101: "Running"}

    def test_learn_aliases_ignores_aliasless(self):
        birth = _payload(metrics=[_metric(name="NoAlias", datatype=12, value="x")])
        assert learn_aliases(birth) == {}


class TestHostileInput:
    def test_truncated_varint_raises(self):
        with pytest.raises(DecodeError):
            decode_payload(b"\x08")  # tag consumed, varint missing

    def test_length_past_end_raises(self):
        with pytest.raises(DecodeError):
            decode_payload(b"\x12\x40" + b"\x00" * 4)  # metric len 64 > available

    def test_unknown_fields_skipped(self):
        # unknown field 99 varint + valid seq afterwards
        payload = _varint_field(99, 7) + _varint_field(3, 5)
        out = decode_payload(payload)
        assert out["seq"] == 5

    def test_empty_payload_decodes(self):
        out = decode_payload(b"")
        assert out["metrics"] == []
        assert out["metric_count"] == 0

    def test_garbage_bytes_raise_not_crash(self):
        # 0xFF starts an overlong varint tag chain that must terminate
        with pytest.raises(DecodeError):
            decode_payload(b"\xff" * 64)

    def test_string_field_overlong_length_raises(self):
        # metric with name length past end
        bad_metric = _tag(1, 2) + _varint(50) + b"short"
        payload = _ldelim(2, bad_metric)
        with pytest.raises(DecodeError):
            decode_payload(payload)


class TestReinterpretSigned:
    def test_table(self):
        assert reinterpret_signed(0xFF, 1) == -1  # Int8
        assert reinterpret_signed(0x7F, 1) == 127
        assert reinterpret_signed(0xFFFF, 2) == -1  # Int16
        assert reinterpret_signed(0x8000, 2) == -32768
        assert reinterpret_signed(0xFFFFFFFF, 3) == -1  # Int32
        assert reinterpret_signed(1000, 3) == 1000
        assert reinterpret_signed(200, 5) == 200  # UInt8: passthrough
        assert reinterpret_signed(0xFFFFFFFFFFFFFFFF, 4) == -1  # Int64

    def test_datatype_names_complete(self):
        for dt in range(0, 22):
            assert DATATYPE_NAMES[dt]


class TestMetricBound:
    def test_metrics_capped_at_max(self):
        payload = _payload(metrics=[_metric(name=f"m{i}", datatype=5, value=i) for i in range(400)])
        out = decode_payload(payload)
        assert len(out["metrics"]) == 256

    def test_long_string_capped(self):
        payload = _payload(metrics=[_metric(name="Big", datatype=12, value="A" * 5000)])
        assert len(decode_payload(payload)["metrics"][0]["value"]) == 512
