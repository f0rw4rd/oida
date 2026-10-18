"""Regression tests for OPCUACodec.parse_error on hostile ERR frames."""

import struct

from oida.fuzz.core.codecs.opcua import OPCUACodec


def _err(tail: bytes) -> bytes:
    return b"ERRF" + struct.pack("<II", 12 + len(tail), 0x80010000) + tail


def test_truncated_reason_length_does_not_raise():
    r = OPCUACodec.parse_error(_err(b"\x00"))
    assert r["status_code"] == 0x80010000
    assert "reason" not in r


def test_reason_longer_than_frame_does_not_raise():
    r = OPCUACodec.parse_error(_err(struct.pack("<i", 50) + b"ab"))
    assert r["status_code"] == 0x80010000


def test_invalid_utf8_reason_does_not_raise():
    r = OPCUACodec.parse_error(_err(struct.pack("<i", 2) + b"\xff\xfe"))
    assert isinstance(r["reason"], str)


def test_valid_reason_still_parsed():
    r = OPCUACodec.parse_error(_err(struct.pack("<i", 2) + b"hi"))
    assert r["reason"] == "hi"
