"""Regression tests for ASN.1 OID content encoding (X.690 8.19)."""

import pytest

from oida.fuzz.primitives.asn1_blocks import ASN1OID, encode_oid_content


def test_first_two_arcs_over_127_use_base128():
    assert encode_oid_content("2.100.3").hex() == "813403"


def test_first_two_arcs_over_255_do_not_raise():
    assert encode_oid_content("2.999.1").hex() == "883701"


def test_common_oids_unchanged():
    assert encode_oid_content("1.2.840.113549").hex() == "2a864886f70d"
    assert encode_oid_content("1.3.6.1.4.1").hex() == "2b06010401"


def test_negative_arc_rejected():
    with pytest.raises(ValueError):
        encode_oid_content("1.3.-6")


def test_asn1oid_accepts_large_first_arcs():
    assert ASN1OID("o", "2.999.1").render().hex() == "0603883701"
