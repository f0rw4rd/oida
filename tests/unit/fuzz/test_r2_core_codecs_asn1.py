"""Round-2 regression tests for core/codecs/asn1.py."""

from oida.fuzz.core.codecs.asn1 import ASN1Builder


def test_context_specific_primitive_honours_constructed_false():
    b = ASN1Builder()
    assert b.build_context_specific(2, b"", constructed=False) == bytes.fromhex("8200")
    assert b.build_context_specific(1, b"\x05", constructed=False) == bytes.fromhex("810105")


def test_context_specific_constructed_default_unchanged():
    b = ASN1Builder()
    assert b.build_context_specific(0, b"\x05\x00") == bytes.fromhex("a0020500")
    assert b.build_context_specific(2, b"", constructed=True) == bytes.fromhex("a200")
