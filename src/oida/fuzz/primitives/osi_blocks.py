"""boofuzz block builders for the TPKT/COTP/Session/Presentation transport stack.

``primitives.osi`` builds the stack as fixed bytes.  These builders produce the
same layout as boofuzz blocks whose enclosing lengths (TPKT, presentation 0x61,
PDV-list 0x30, single-ASN1-type [0]) are *recomputed* over the actual body, so a
fuzzed inner field can never leave the transport framing malformed (a malformed
frame is dropped by the server before the targeted parser sees the mutation).
Deliberate length lies belong inside the ``children`` passed in, never in the
wrappers.
"""

from boofuzz import Block, Size, Static

from oida.fuzz.primitives.asn1_blocks import BERSize


def tpkt_header() -> Block:
    """TPKT header (03 00 + 2-byte big-endian length bound to block ``rest``).

    RFC 1006: the length covers the entire TPKT including its own 4-byte header,
    hence ``offset=4``.
    """
    return Block(
        name="tpkt_header",
        children=(
            Static(name="tpkt_version", default_value=b"\x03\x00"),
            Size(
                name="tpkt_length",
                block_name="rest",
                endian=">",
                length=2,
                output_format="binary",
                fuzzable=False,
                offset=4,
            ),
        ),
    )


def tpkt_wrapped(children: tuple) -> tuple:
    """``(tpkt_header, Block("rest", children))``: TPKT length recomputed over ``children``.

    ``children`` may carry its own COTP/session/presentation bytes (used by the
    layer-attack requests that fuzz those layers themselves).
    """
    return (tpkt_header(), Block(name="rest", children=tuple(children)))


def osi_data_children(prefix: str, mms_children: tuple) -> tuple:
    """TPKT + COTP DT + Session GT/DT + Presentation wrapper around MMS content.

    Mirrors ``MMSStackBuilder.build_data_transfer``::

        TPKT(len) 02 f0 80 | 01 00 01 00 | 61 L { 30 L { 02 01 03  a0 L { <MMS> } } }

    ``prefix`` keeps element names unique within a request.
    """
    p = prefix
    return tpkt_wrapped(
        (
            Static(name=f"{p}_cotp_dt", default_value=b"\x02\xf0\x80"),
            Static(name=f"{p}_session_gt_dt", default_value=b"\x01\x00\x01\x00"),
            Static(name=f"{p}_pres_tag", default_value=b"\x61"),
            BERSize(f"{p}_pres_len", f"{p}_pres", fuzzable=False),
            Block(
                name=f"{p}_pres",
                children=(
                    Static(name=f"{p}_pdv_tag", default_value=b"\x30"),
                    BERSize(f"{p}_pdv_len", f"{p}_pdv", fuzzable=False),
                    Block(
                        name=f"{p}_pdv",
                        children=(
                            Static(name=f"{p}_ctx_id", default_value=b"\x02\x01\x03"),
                            Static(name=f"{p}_single_tag", default_value=b"\xa0"),
                            BERSize(f"{p}_single_len", f"{p}_single", fuzzable=False),
                            Block(name=f"{p}_single", children=tuple(mms_children)),
                        ),
                    ),
                ),
            ),
        )
    )
