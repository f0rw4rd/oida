"""Regression tests for SmartString review findings."""

from oida.fuzz.primitives.dynamic import SmartString
from oida.fuzz.primitives.smart_string import StringContext


def test_radamsa_high_bytes_reach_the_wire():
    s = SmartString("u", "admin", context=StringContext.CREDENTIAL)
    rendered = [s.encode(m) for m in s._radamsa_mutations("admin")]
    assert any(any(b > 0x7F for b in r) for r in rendered)


def test_context_and_radamsa_payloads_respect_max_len():
    s = SmartString("a", "switch01", context=StringContext.PATH, max_len=8)
    rendered = [s.encode(m) for m in s.mutations("switch01")]
    assert rendered
    assert max(len(r) for r in rendered) <= 8


def test_context_and_radamsa_payloads_respect_size():
    s = SmartString("a", "switch01", context=StringContext.PATH, size=8)
    assert {len(s.encode(m)) for m in s.mutations("switch01")} == {8}
