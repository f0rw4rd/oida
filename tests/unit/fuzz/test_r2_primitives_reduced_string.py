"""Round-2 regression tests for primitives/reduced_string.py."""

import pytest

from oida.fuzz.primitives.dynamic import SmartString


@pytest.mark.parametrize("enc", ["ascii", "utf-8", "utf8", "UTF_8", "us-ascii"])
def test_raw_byte_payloads_survive_default_encodings(enc):
    p = SmartString("f", "A", encoding=enc)
    assert p.encode("\xde\xad\xbe\xef") == b"\xde\xad\xbe\xef"
    assert p.encode("\xff" * 4) == b"\xff" * 4
    assert p.encode("\xc0\x80") == b"\xc0\x80"


def test_default_smartstring_is_not_question_marks():
    p = SmartString("f", "A")
    assert p.encode("\xff" * 4) == b"\xff\xff\xff\xff"


def test_other_encoding_still_honored():
    p = SmartString("f", "A", encoding="utf-16-le")
    assert p.encode("\xff") == "\xff".encode("utf-16-le")
