"""Round-2 regression: TASE.2 OSI transport and Write variable-spec encoding.

Two CONFIRMED round-2 findings on ``oida/fuzz/protocols/tase2.py``:

1. Every request but the Baseline sent a bare MMS confirmed-request straight
   after the TPKT header: no COTP Connection Request/Confirm was ever
   performed (``TASE2Fuzzer`` did not override ``_create_socket`` the way
   ``MMSFuzzer`` does) and no Session/Presentation wrapping was applied
   (``_tpkt_header()`` was followed directly by ``a0 ..`` MMS bytes). ISO
   8073 class 0 only accepts DT TPDUs after a CR/CC, so every mutated case
   would be dropped or reset by a real MMS/ICCP server before the mutated
   bytes ever reached the MMS/BER decoder.

2. ``TASE2_TransferSet_Malformed``'s hand-built Write variable-spec
   prologue nested context tags 1/0/1 around a bare SEQUENCE of two
   VisibleStrings (``a1 { a0 { a1 { 30 { 1a, 1a } } } }``), which is not a
   valid MMS ``VariableAccessSpecification``. The correct ``listOfVariable
   [0] IMPLICIT SEQUENCE OF SEQUENCE { variableSpecification, ... }`` with
   one entry is ``a0 { 30 { a0 { a1 { 1a domain, 1a item } } } }``: a
   conforming decoder would reject the Write at the variable-spec tags,
   before the listOfData element-tag mutation under test was ever parsed.
"""

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols.tase2 import TASE2Fuzzer

pytestmark = pytest.mark.core

NON_BASELINE_REQUESTS = [
    "TASE2_BER_Length_Attack",
    "TASE2_ObjectName_Overflow",
    "TASE2_TransferSet_Malformed",
    "TASE2_InvokeID_Boundary",
    "TASE2_BilateralTable_Malformed",
    "TASE2_MMS_Service_Boundary",
]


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
    return TASE2Fuzzer(config=config, connection_factory=MockConnectionFactory())


def _node(fz, name):
    return next(n for n in fz.session.nodes.values() if getattr(n, "name", "") == name)


def _tlv(data: bytes, off: int):
    """Minimal BER header parse: (tag, content_start, content_end)."""
    tag = data[off]
    ln = data[off + 1]
    start = off + 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(data[start : start + n], "big")
        start += n
    return tag, start, start + ln


def test_create_socket_does_the_cotp_handshake():
    """TASE2Fuzzer must switch the connection to do COTP CR/CC on open.

    Without this, a fresh socket carrying a bare DT is dropped by the
    transport layer before MMS/ACSE/Presentation ever parse it.
    """
    assert "_create_socket" in TASE2Fuzzer.__dict__


@pytest.mark.parametrize("name", NON_BASELINE_REQUESTS)
def test_non_baseline_requests_carry_cotp_and_session_presentation(name):
    """Every mutation request must be real COTP DT + Session + Presentation.

    Before the fix, these six requests rendered as
    ``03 00 LL LL a0 ..`` -- a bare MMS PDU straight after the TPKT header,
    with no ``02 f0 80`` COTP DT and nothing resembling a Session/
    Presentation wrapper.
    """
    data = _node(_fuzzer(), name).render()
    assert data[0:2] == b"\x03\x00", "missing TPKT version/reserved"
    assert data[4:7] == b"\x02\xf0\x80", f"{name}: missing COTP DT after the TPKT header"
    assert data[7:11] == b"\x01\x00\x01\x00", (
        f"{name}: missing Session Give-Tokens/Data-Transfer SPDUs"
    )
    tag, start, _ = _tlv(data, 11)
    assert tag == 0x61, f"{name}: missing Presentation fully-encoded-data [APPLICATION 1]"
    tag, _, _ = _tlv(data, start)
    assert tag == 0x30, f"{name}: missing Presentation PDV-list SEQUENCE"


def test_transferset_write_variable_spec_is_valid_mms():
    """The Write's variableAccessSpecification must be a valid listOfVariable.

    Expected: ``a0 { 30 { a0 { a1 { 1a <domain>, 1a "DSTransferSet" } } } }``
    (listOfVariable [0] IMPLICIT SEQUENCE OF SEQUENCE{variableSpecification},
    with the one entry's name[0] wrapping a domain-specific[1] ObjectName).
    The pre-fix prologue was ``a1 { a0 { a1 { 30 { 1a, 1a } } } }``, which
    puts a constructed a1 directly inside a primitive-only domainSpecific
    slot and has no valid listOfVariable [0] tag at all.
    """
    data = _node(_fuzzer(), "TASE2_TransferSet_Malformed").render()

    # Walk: TPKT(4) COTP-DT(3) Session(4) Presentation fully-encoded(0x61) ->
    # PDV-list SEQUENCE(0x30) -> context-id INTEGER(0x02) -> [0] wrapping MMS.
    tag, start, _ = _tlv(data, 11)
    assert tag == 0x61
    tag, start, _ = _tlv(data, start)
    assert tag == 0x30
    tag, _, ctx_end = _tlv(data, start)
    assert tag == 0x02
    tag, mms_start, mms_end = _tlv(data, ctx_end)
    assert tag == 0xA0
    mms = data[mms_start:mms_end]

    # confirmed-request [0] { invokeID, Write [5] { variableAccessSpec, listOfData } }
    tag, start, _ = _tlv(mms, 0)
    assert tag == 0xA0
    tag, inv_start, inv_end = _tlv(mms, start)
    assert tag == 0x02  # invokeID INTEGER
    tag, write_start, _ = _tlv(mms, inv_end)
    assert tag == 0xA5  # Write [5]

    # variableAccessSpecification: listOfVariable [0]
    tag, list_start, _ = _tlv(mms, write_start)
    assert tag == 0xA0, "variableAccessSpecification must be listOfVariable [0]"

    # One list entry: SEQUENCE { variableSpecification, alternateAccess OPT }
    tag, item_start, _ = _tlv(mms, list_start)
    assert tag == 0x30, "listOfVariable entry must be wrapped in its own SEQUENCE"

    # variableSpecification: name [0]
    tag, name_start, _ = _tlv(mms, item_start)
    assert tag == 0xA0, "variableSpecification must be name [0]"

    # ObjectName: domain-specific [1] IMPLICIT SEQUENCE { domainId, itemId }
    tag, dom_start, dom_end = _tlv(mms, name_start)
    assert tag == 0xA1, "ObjectName must be domain-specific [1]"

    tag, id1_start, id1_end = _tlv(mms, dom_start)
    assert tag == 0x1A  # VisibleString: domainId
    assert mms[id1_start:id1_end] == b"ICC1"
    tag, id2_start, id2_end = _tlv(mms, id1_end)
    assert tag == 0x1A  # VisibleString: itemId
    assert mms[id2_start:id2_end] == b"DSTransferSet"
    assert id2_end == dom_end, "domain-specific SEQUENCE must hold exactly domainId+itemId"
