"""Round-2 regression tests for snmp_common request builders."""

import pytest

from oida.fuzz.protocols.snmp_common import (
    build_get_next_request,
    build_get_request,
    build_set_request,
    encode_oid,
)


def _tlv(data, pos):
    tag = data[pos]
    ln = data[pos + 1]
    assert ln < 0x80
    return tag, data[pos + 2 : pos + 2 + ln], pos + 2 + ln


def _first_varbind_oid_tlv(msg):
    _, body, _ = _tlv(msg, 0)  # message SEQUENCE
    pos = 0
    for _ in range(2):  # version, community
        _, _, pos = _tlv(body, pos)
    _, pdu, _ = _tlv(body, pos)  # PDU
    pos = 0
    for _ in range(3):  # request-id, error-status, error-index
        _, _, pos = _tlv(pdu, pos)
    _, vbl, _ = _tlv(pdu, pos)
    _, vb, _ = _tlv(vbl, 0)
    return _tlv(vb, 0)


@pytest.mark.parametrize(
    "builder,suffix",
    [
        (build_get_request, "1.1.0"),
        (build_get_next_request, "1.0"),
        (build_set_request, "1.3.0"),
    ],
)
def test_oid_is_single_wrapped(builder, suffix):
    prefix = "1.3.6.1.4.1.99"
    msg = builder("x", b"\x02\x01\x00", 5, "public", prefix).render()
    tag, content, _ = _first_varbind_oid_tlv(msg)
    assert tag == 0x06
    assert bytes([tag, len(content)]) + content == encode_oid(f"{prefix}.{suffix}")
