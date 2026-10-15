"""boofuzz block builders for the TPKT/COTP/Session/Presentation transport stack.

``primitives.osi`` builds the stack as fixed bytes.  These builders produce the
same layout as a single boofuzz ``Block`` whose ``encoder`` wraps the rendered
children, so the enclosing lengths (TPKT, presentation 0x61, PDV-list 0x30,
single-ASN1-type [0]) are *recomputed* over the actual body.  A fuzzed inner
field can therefore never leave the transport framing malformed (a malformed
frame is dropped by the server before the targeted parser sees the mutation).

Deliberate length lies belong inside the ``children`` passed in, never in the
wrappers.  Using the Block encoder (rather than Size/Static siblings) adds no
extra leaf fields to the request, so fuzzable-field ratios are unaffected.
"""

import struct

from boofuzz import Block

from oida.fuzz.primitives.asn1 import encode_ber_length

_COTP_DT = b"\x02\xf0\x80"
_SESSION_GT_DT = b"\x01\x00\x01\x00"


def tpkt_frame(body: bytes) -> bytes:
    """Prefix ``body`` with a TPKT header whose length (RFC 1006) covers the whole frame."""
    return b"\x03\x00" + struct.pack(">H", (len(body) + 4) & 0xFFFF) + body


def osi_data_frame(mms: bytes) -> bytes:
    """TPKT | COTP DT | Session GT/DT | Presentation { PDV-list { ctx 3, [0] mms } }.

    Same layout as ``MMSStackBuilder.build_data_transfer`` with every enclosing
    length computed from the actual ``mms`` bytes.
    """
    single = b"\xa0" + encode_ber_length(len(mms)) + mms
    pdv = b"\x02\x01\x03" + single
    pdv_list = b"\x30" + encode_ber_length(len(pdv)) + pdv
    pres = b"\x61" + encode_ber_length(len(pdv_list)) + pdv_list
    return tpkt_frame(_COTP_DT + _SESSION_GT_DT + pres)


def tpkt_wrapped(children: tuple, name: str = "tpkt_frame") -> tuple:
    """One Block whose TPKT length is recomputed over ``children``.

    ``children`` may carry their own COTP/session/presentation bytes (used by the
    layer-attack requests that fuzz those layers themselves).
    """
    return (Block(name=name, children=tuple(children), encoder=tpkt_frame),)


def osi_data_children(prefix: str, mms_children: tuple) -> tuple:
    """One Block wrapping MMS-layer ``mms_children`` in the full data-transfer stack.

    ``prefix`` keeps the block name unique within a request.
    """
    return (Block(name=f"{prefix}_osi", children=tuple(mms_children), encoder=osi_data_frame),)
