"""Regression: TASE.2 hand-built MMS PDUs must carry correct enclosing BER lengths.

The confirmed-request [0] and the Write [5] / Read [4] service tags were emitted
with hard-coded or missing length octets, so every case was rejected on framing
before the invoke-id / object-name / element-tag mutation under test was parsed.
"""

import pytest
from boofuzz.mutation_context import MutationContext

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS


def _fuzzer():
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=102,
        protocol_type=ProtocolType.TCP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    return PROTOCOL_FUZZERS["tase2"](config=config, connection_factory=MockConnectionFactory())


def _node(fz, name):
    return next(n for n in fz.session.nodes.values() if getattr(n, "name", "") == name)


def _tlv(data: bytes, off: int):
    """Strict BER header parse: (tag, content_start, content_end); asserts it fits."""
    tag = data[off]
    ln = data[off + 1]
    start = off + 2
    if ln & 0x80:
        n = ln & 0x7F
        assert 0 < n <= 4, f"bad length-of-length {ln:#x} at {off}"
        ln = int.from_bytes(data[start : start + n], "big")
        start += n
    return tag, start, start + ln


def _mms_slice(data: bytes) -> bytes:
    """Return the MMS PDU inside the TPKT/COTP/Session/Presentation wrapping.

    Every non-Baseline request now sends a real COTP DT (not a bare MMS PDU
    straight after the TPKT header), wrapped in Session Give-Tokens+Data
    Transfer SPDUs and a Presentation PDV-list, so the MMS confirmed-request
    no longer starts right after byte 4.
    """
    assert data[4:7] == b"\x02\xf0\x80", "missing COTP DT after the TPKT header"
    assert data[7:11] == b"\x01\x00\x01\x00", "missing Session Give-Tokens/Data-Transfer SPDUs"
    tag, start, end = _tlv(data, 11)
    assert tag == 0x61, "missing Presentation fully-encoded-data"
    tag, start, _ = _tlv(data, start)
    assert tag == 0x30, "missing Presentation PDV-list SEQUENCE"
    tag, _, ctx_end = _tlv(data, start)
    assert tag == 0x02, "missing PDV presentation-context-identifier"
    tag, mms_start, mms_end = _tlv(data, ctx_end)
    assert tag == 0xA0, "missing Presentation single-ASN1-type [0] wrapping the MMS PDU"
    return data[mms_start:mms_end]


def _check_cr(mms: bytes, service_tag: int | None) -> int:
    """Assert the BER lengths are self-consistent; return the PDU's top-level tag."""
    tag, start, end = _tlv(mms, 0)
    assert tag == 0xA0
    assert end == len(mms), f"confirmed-request declares {end - start}, has {len(mms) - start}"
    if service_tag is not None:
        inv_tag, _, inv_end = _tlv(mms, start)
        assert inv_tag == 0x02
        stag, sstart, send = _tlv(mms, inv_end)
        assert stag == service_tag
        assert send == len(mms), f"service declares {send - sstart}, has {len(mms) - sstart}"
    return tag


CASES = [
    ("TASE2_InvokeID_Boundary", 0xA4),
    ("TASE2_TransferSet_Malformed", 0xA5),
    ("TASE2_BilateralTable_Malformed", 0xA4),
    ("TASE2_MMS_Service_Boundary", None),
]


@pytest.mark.parametrize("name,service_tag", CASES)
def test_default_render_has_consistent_ber_lengths(name, service_tag):
    data = _node(_fuzzer(), name).render()
    mms = _mms_slice(data)
    assert _check_cr(mms, service_tag) == 0xA0  # confirmed-request PDU
    assert _tlv(mms, 0)[2] == len(mms)  # outer length covers exactly the MMS PDU


@pytest.mark.parametrize("name,service_tag", CASES)
def test_ber_lengths_stay_consistent_under_mutation(name, service_tag):
    fz = _fuzzer()
    node = _node(fz, name)
    checked = 0
    for mutation in node.get_mutations():
        data = node.render(MutationContext(mutation))
        _check_cr(_mms_slice(data), service_tag)
        checked += 1
        if checked >= 60:
            break
    assert checked > 0
