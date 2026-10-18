"""Round-2 regression tests for the MMS codec BER structure.

ISO 9506-2: IMPLICIT INTEGER/BOOLEAN/NULL/BIT STRING/Identifier fields
carry primitive context tags (0x80|n); CHOICEs are wrapped by explicit tags;
listOfVariable items are SEQUENCEs.
"""

import pytest

from oida.fuzz.core.codecs.mms import MMSCodec

pytestmark = pytest.mark.core


def test_identify_is_primitive_null():
    assert MMSCodec().build_identify_request() == bytes.fromhex("a0050201008200")


def test_boolean_is_primitive():
    assert MMSCodec().build_mms_boolean(True) == bytes.fromhex("8301ff")


def test_initiate_fields_primitive_and_detail_valid():
    pdu = MMSCodec().build_initiate_request()
    assert pdu[0] == 0xA8
    body = pdu[2:]
    assert body.startswith(bytes.fromhex("800300fde8810105820105830104a4"))
    detail = body[body.index(b"\xa4") + 2 :]
    assert detail[:3] == bytes.fromhex("800101")  # version 1, not 257
    assert detail[3:8] == bytes.fromhex("810305f100")  # 11-bit CBB
    assert detail[8] == 0x82


def test_get_name_list_scope_and_class():
    pdu = MMSCodec().build_get_name_list_request(9, "LD")
    assert bytes.fromhex("a003800109a10481024c44") in pdu
    vmd = MMSCodec().build_get_name_list_request(9, None, "X")
    assert bytes.fromhex("a003800109a1028000820158") in vmd


def test_read_request_structure():
    pdu = MMSCodec().build_read_request([("A", "LD")])
    # a1 { a0 { 30 { a0 { a1 { 1a 'LD' 1a 'A' } } } } }
    assert bytes.fromhex("a10fa00d300ba009a1071a024c441a0141") in pdu
    vmd = MMSCodec().build_read_request([("A", None)], specification_with_result=True)
    assert bytes.fromhex("8001ffa1") in vmd
    assert bytes.fromhex("3005a003800141") in vmd


def test_write_request_structure():
    c = MMSCodec()
    pdu = c.build_write_request([("A", "LD")], [c.build_mms_boolean(True)])
    # a5 { a0 { 30 {...} } a0 { 83 01 ff } }
    assert bytes.fromhex("a00d300ba009a1071a024c441a0141") in pdu
    assert pdu.endswith(bytes.fromhex("a0038301ff"))


def _tlv(buf: bytes, pos: int):
    """Minimal BER walk: return (tag, content_start, content_end)."""
    tag = buf[pos]
    ln = buf[pos + 1]
    start = pos + 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[pos + 2 : pos + 2 + n], "big")
        start = pos + 2 + n
    return tag, start, start + ln


def test_read_list_of_variable_wraps_each_spec_in_own_sequence():
    specs = [("A", "LD"), ("B", None), ("C", "LD2")]
    for codec_call in (
        MMSCodec().build_read_request(specs),
        MMSCodec().build_write_request(specs, [b"\x83\x01\xff"] * 3),
    ):
        pdu = codec_call
        # Locate the listOfVariable [0] by its first per-variable SEQUENCE.
        idx = next(i for i in range(len(pdu) - 2) if pdu[i] == 0xA0 and pdu[i + 2] == 0x30)
        tag, s, e = _tlv(pdu, idx)
        assert tag == 0xA0
        elems = []
        pos = s
        while pos < e:
            t, cs, ce = _tlv(pdu, pos)
            elems.append((t, pdu[cs:ce]))
            pos = ce
        assert pos == e
        assert [t for t, _ in elems] == [0x30, 0x30, 0x30]
        # each SEQUENCE holds exactly one variableSpecification [0]
        for _, content in elems:
            t, cs, ce = _tlv(content, 0)
            assert t == 0xA0 and ce == len(content)
