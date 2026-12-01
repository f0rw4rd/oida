"""TASE.2 / ICCP (IEC 60870-6) Protocol Fuzzer.

TASE.2 (Telecontrol Application Service Element 2, a.k.a. ICCP - Inter-Control
Center Communications Protocol) rides on ISO 9506 MMS over the OSI stack on
TCP/102, exactly like IEC 61850 MMS. The wire framing (TPKT/COTP/Session/
Presentation/ACSE + MMS PDU, ASN.1/BER) is therefore identical to the MMS
fuzzer, and this module deliberately *reuses* the shared MMS codec
(``oida.fuzz.core.codecs.mms.MMSCodec``) and OSI framing primitives
(``oida.fuzz.primitives.osi``) rather than re-implementing them.

What is TASE.2-specific is the *named-object* layer carried inside the MMS
services: the Bilateral Table, VCC/ICC-scoped named variables, and Transfer-Set
objects (``Transfer_Set_Name``, ``DSTransferSet``). The parser bugs live in the
same MMS/BER decode paths (object-name identifier length handling, structure
element tags) - see CVE-2014-2357, an ICCP-family parser DoS reachable from a
crafted MMS/ICCP PDU.

Requests (strict 1:1 gating - one advertised RequestInfo == one connected
boofuzz Request node with the same name):

    TASE2_Baseline               baseline   valid MMS Initiate + GetNameList/Read of a Bilateral Table object
    TASE2_BER_Length_Attack      malformed  MMS BER length attacks on the PDU wrapping a TASE.2 Read (CVE-2014-2357)
    TASE2_ObjectName_Overflow    overflow   ICCP object name with over-declared Identifier length (64/256/1024)
    TASE2_TransferSet_Malformed  malformed  DSTransferSet Write with malformed structure/element tags
    TASE2_InvokeID_Boundary      boundary   MMS invoke-id boundary {0, 0x7FFFFFFF, 0xFFFFFFFF}
    TASE2_BilateralTable_Malformed  malformed  Bilateral Table access with malformed AA-specific/domain reference
    TASE2_MMS_Service_Boundary   boundary   MMS confirmed-service-request tag over valid+reserved
"""

import logging
from typing import List

from boofuzz import Block, Group, Request, Size, Static

from oida.fuzz.core.base_fuzzer import BaseFuzzer, RequestInfo
from oida.fuzz.core.codecs.asn1 import ber_content as _ber_content
from oida.fuzz.core.codecs.mms import MMSCodec, MMSObjectClass
from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.primitives.asn1_blocks import BERSize
from oida.fuzz.primitives.asn1 import encode_ber_context_tag, encode_ber_integer, encode_ber_length
from oida.fuzz.primitives.dynamic import SmartBytes, SmartString, StringContext
from oida.fuzz.primitives.osi import MMSStackBuilder, wrap_in_tpkt_cotp
from oida.fuzz.protocols.mms import apply_cotp_handshake

logger = logging.getLogger(__name__)


def _tpkt_header() -> Block:
    """TPKT header (version/reserved 0x03 0x00 + 2-byte big-endian length).

    RFC 1006: the TPKT length field covers the *entire* TPKT, including its own
    4-byte header. A Size bound to the payload block with offset=4 recomputes it
    from the actual rendered payload, so it stays correct under mutation instead
    of a hardcoded 0x000c.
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


def _osi_rest(mms_children: tuple) -> Block:
    """Wrap an MMS-layer PDU in COTP DT + Session GT/DT + Presentation PDV-list.

    Every request except the Baseline sends a bare MMS confirmed-request
    straight after the TPKT header, with no COTP Connection Request/Confirm
    ever performed and no Session/Presentation wrapping - ISO 8073 class 0
    only accepts DT TPDUs after a CR/CC, so a real MMS/ICCP server drops or
    resets every one of these before the mutated bytes ever reach the MMS/
    BER decoder. ``TASE2Fuzzer._create_socket`` does the CR/CC on connect;
    this wraps the per-request data the same way
    ``MMSStackBuilder.build_data_transfer`` (``primitives/osi.py``) does for
    an established association, except every enclosing length is a
    ``BERSize``/``Size`` bound to the rendered payload block, so it stays
    correct when boofuzz mutates the MMS content nested inside - the same
    pattern already used for ``write_cr_len``/``list_of_data_len`` below.

    Bound to the ``"rest"`` block name so ``_tpkt_header()``'s
    ``Size(block_name="rest")`` keeps covering the whole TPKT payload.
    """
    return Block(
        name="rest",
        children=(
            Static(name="cotp_dt", default_value=b"\x02\xf0\x80"),
            Static(name="session_gt_dt", default_value=b"\x01\x00\x01\x00"),
            Static(name="pres_fed_tag", default_value=b"\x61"),
            BERSize(name="pres_fed_len", block_name="pres_pdv_seq", fuzzable=False),
            Block(
                name="pres_pdv_seq",
                children=(
                    Static(name="pres_pdv_seq_tag", default_value=b"\x30"),
                    BERSize(name="pres_pdv_seq_len", block_name="pres_pdv_content", fuzzable=False),
                    Block(
                        name="pres_pdv_content",
                        children=(
                            Static(name="pres_ctx_id", default_value=encode_ber_integer(3)),
                            Static(name="pres_mms_tag", default_value=b"\xa0"),
                            BERSize(name="pres_mms_len", block_name="mms_pdu", fuzzable=False),
                            Block(name="mms_pdu", children=mms_children),
                        ),
                    ),
                ),
            ),
        ),
    )


class TASE2Fuzzer(BaseFuzzer):
    """TASE.2 / ICCP (IEC 60870-6) fuzzer.

    TASE.2 is MMS with ICCP-specific named objects, so this fuzzer reuses the
    shared MMS codec and OSI/COTP/BER framing and layers ICCP object-name and
    Transfer-Set malformations on top of the MMS/BER decode paths.
    """

    # Mirror the MMS fuzzer: identify-probe crash oracle every 10 test cases.
    DEFAULT_MONITORS = "mms:10"

    PROTOCOL_OPTIONS = {
        "domain_name": {
            "type": str,
            "default": "ICC1",
            "description": "TASE.2 ICC (Inter-Control-Center) domain / bilateral-table scope",
            "example": "ICC1",
        },
        "bilateral_table_id": {
            "type": str,
            "default": "Bilateral_Table_1",
            "description": "Bilateral Table (BLT) object identifier",
            "example": "BLT_UTIL_A_B",
        },
        "max_pdu_size": {
            "type": int,
            "default": 65000,
            "description": "Proposed max MMS PDU size in the Initiate request",
            "example": "8192",
        },
    }

    # ICCP / TASE.2 named objects that live in the VCC/ICC data model.
    ICCP_OBJECTS = [
        "Transfer_Set_Name",
        "DSTransferSet",
        "Bilateral_Table_ID",
        "Data_Value",
    ]

    @classmethod
    def get_request_definitions(cls) -> List[RequestInfo]:
        return [
            RequestInfo(
                "TASE2_Baseline",
                "Valid MMS Initiate + GetNameList/Read of a Bilateral Table object",
                "baseline",
            ),
            RequestInfo(
                "TASE2_BER_Length_Attack",
                "MMS BER length attacks (truncated/over-long/0x81/0x82) on a TASE.2 Read (CVE-2014-2357)",
                "malformed",
            ),
            RequestInfo(
                "TASE2_ObjectName_Overflow",
                "ICCP object name with over-declared Identifier length (64/256/1024)",
                "overflow",
            ),
            RequestInfo(
                "TASE2_TransferSet_Malformed",
                "DSTransferSet Write with malformed structure/element tags",
                "malformed",
            ),
            RequestInfo(
                "TASE2_InvokeID_Boundary",
                "MMS invoke-id boundary over {0, 0x7FFFFFFF, 0xFFFFFFFF}",
                "boundary",
            ),
            RequestInfo(
                "TASE2_BilateralTable_Malformed",
                "Bilateral Table access with malformed AA-specific/domain reference",
                "malformed",
            ),
            RequestInfo(
                "TASE2_MMS_Service_Boundary",
                "MMS confirmed-service-request tag over valid+reserved values",
                "boundary",
            ),
        ]

    def __init__(self, config: FuzzerConfig, connection_factory=None):
        config.protocol_type = ProtocolType.TCP
        super().__init__(config, connection_factory)
        # Reuse the shared MMS PDU codec for all ICCP/TASE.2 message building.
        self._codec = MMSCodec()
        self._osi = MMSStackBuilder()

    def _create_socket(self):
        """Fuzz connections do COTP CR/CC on open so DT TPDUs are accepted.

        TASE.2 rides on the same OSI stack as MMS (ISO 8073 class 0 only
        accepts DT TPDUs after a Connection-Request/Connection-Confirm), so
        this reuses MMSFuzzer's COTP handshake (plaintext and TLS) rather than
        re-implementing the handshake.
        """
        conn = super()._create_socket()
        return apply_cotp_handshake(conn, self._tase2_initiate_packet())

    # ------------------------------------------------------------------
    # TASE.2 message builders (thin wrappers over the reused MMS codec)
    # ------------------------------------------------------------------
    def _domain(self) -> str:
        return self.config.get_option("domain_name", "ICC1")

    def _blt_id(self) -> str:
        return self.config.get_option("bilateral_table_id", "Bilateral_Table_1")

    def _tase2_read_pdu(self) -> bytes:
        """MMS Read confirmed-request of a domain-specific (ICC) Bilateral Table object."""
        return self._codec.build_read_request([(self._blt_id(), self._domain())])

    def _tase2_initiate_packet(self) -> bytes:
        """Full-OSI-stack MMS Initiate request (COTP CR is handled at connect time)."""
        max_pdu = self.config.get_option("max_pdu_size", 65000)
        mms_initiate = self._codec.build_initiate_request(local_detail_calling=max_pdu)
        return self._osi.build_initiate_request(mms_initiate)

    # ------------------------------------------------------------------
    # Protocol definition
    # ------------------------------------------------------------------
    def _define_protocol(self) -> None:
        codec = self._codec
        domain = self._domain()

        # ---- 1. Baseline: valid Initiate + GetNameList/Read of Bilateral Table ----
        getnamelist_pdu = codec.build_get_name_list_request(
            object_class=MMSObjectClass.NAMED_VARIABLE, object_scope=domain
        )
        baseline_payload = self._tase2_initiate_packet() + wrap_in_tpkt_cotp(getnamelist_pdu)
        baseline_req = Request(
            name="TASE2_Baseline",
            children=(Static(name="tase2_baseline_payload", default_value=baseline_payload),),
        )

        # ---- 2. BER length attacks on the MMS PDU wrapping a TASE.2 Read ----
        # Reuse the MMS codec to build a real Read, then replay it with the
        # confirmed-request [0] (0xA0) outer length octet mutated to the classic
        # truncated / over-long / length-of-length forms (0x81 / 0x82 / 0x84).
        read_pdu = self._tase2_read_pdu()
        read_content = _ber_content(read_pdu)  # everything inside the [0] wrapper
        ber_length_req = Request(
            name="TASE2_BER_Length_Attack",
            children=(
                _tpkt_header(),
                _osi_rest(
                    (
                        Group(
                            name="confirmed_req_len",
                            values=[
                                b"\xa0\x84\xff\xff\xff\xff",  # 4-byte length-of-length, absurd length
                                b"\xa0\x82\xff\xff",  # 2-byte over-long length (65535)
                                b"\xa0\x81\xff",  # 1-byte long-form length (255)
                                b"\xa0\x81\x00",  # long-form length declaring zero
                                b"\xa0\x82\x00",  # truncated 0x82 (missing 2nd length octet)
                                b"\xa0\x80",  # BER indefinite length (illegal in DER)
                            ],
                        ),
                        Static(name="tase2_read_content", default_value=read_content),
                    ),
                ),
            ),
        )

        # ---- 3. ICCP object-name overflow: over-declared Identifier length ----
        # A domain-specific ItemId [1] VisibleString whose declared length claims
        # 64/256/1024 octets while far fewer are supplied -> classic OOB read in
        # ICCP name handling. SmartBytes supplies the variable object-name field.
        objname_req = Request(
            name="TASE2_ObjectName_Overflow",
            children=(
                _tpkt_header(),
                _osi_rest(
                    (
                        # Read [4] -> variableAccessSpecification -> domainSpecific ItemId [1a]
                        Static(
                            name="read_itemid_prologue",
                            default_value=b"\xa0\x20\x02\x01\x01\xa4\x1b\xa1\x19\xa0\x17\xa0\x15\x1a",
                        ),
                        Group(
                            name="declared_name_len",
                            values=[
                                encode_ber_length(64),  # 0x40
                                encode_ber_length(256),  # 0x82 0x01 0x00
                                encode_ber_length(1024),  # 0x82 0x04 0x00
                            ],
                        ),
                        # ICCP domainSpecific ItemId [1] VisibleString identifier.
                        # CREDENTIAL adds identifier-injection payloads (NULL truncation,
                        # homoglyph, control chars) - the CVE-2014-2357 ICCP name-handling
                        # decode class. Frame-safe: the enclosing declared_name_len is a
                        # separate (intentionally decoupled) Group and the TPKT/COTP prologue
                        # is Static, so a variable name length recomputes no enclosing length.
                        SmartString(
                            name="iccp_object_name",
                            default_value="Transfer_Set_Name",
                            size=17,
                            max_len=1024,
                            fuzzable=True,
                            context=StringContext.CREDENTIAL,
                        ),
                    ),
                ),
            ),
        )

        # ---- 4. DSTransferSet Write with malformed structure/element tags ----
        # Build a legitimate Write of the DSTransferSet object, then corrupt the
        # Data structure element tags carried inside listOfData.
        write_prologue = _ber_content(
            codec.build_write_request([("DSTransferSet", domain)], [codec.build_mms_boolean(True)])
        )[:0]  # only used to force codec reuse; real bytes built below
        transferset_req = Request(
            name="TASE2_TransferSet_Malformed",
            children=(
                _tpkt_header(),
                _osi_rest(
                    (
                        # confirmed-request [0] { invokeID, Write [5] { name, listOfData [0] } }
                        # with every enclosing BER length recomputed; only the
                        # listOfData elements below are malformed.
                        Static(name="write_cr_tag", default_value=b"\xa0"),
                        BERSize(name="write_cr_len", block_name="write_cr", fuzzable=False),
                        Block(
                            name="write_cr",
                            children=(
                                Static(name="write_invoke_id", default_value=b"\x02\x01\x02"),
                                Static(name="write_service_tag", default_value=b"\xa5"),
                                BERSize(
                                    name="write_service_len",
                                    block_name="write_service",
                                    fuzzable=False,
                                ),
                                Block(
                                    name="write_service",
                                    children=(
                                        # listOfVariable [0] IMPLICIT SEQUENCE OF SEQUENCE {
                                        #   variableSpecification VariableSpecification,
                                        #   alternateAccess [0] AlternateAccess OPTIONAL
                                        # }
                                        # with one entry: name [0] -> domainSpecific [1]
                                        # SEQUENCE { domainId, itemId } "DSTransferSet".
                                        # domainSpecific is IMPLICIT so it carries no inner
                                        # SEQUENCE tag, but the per-item SEQUENCE wrapping the
                                        # VariableSpecification itself is still required ->
                                        # a0 { 30 { a0 { a1 { 1a domain, 1a item }}}}.
                                        Static(
                                            name="write_dstransferset_prologue",
                                            default_value=encode_ber_context_tag(
                                                0,
                                                codec.build_sequence(
                                                    codec._build_variable_specification(
                                                        "DSTransferSet", domain
                                                    )
                                                ),
                                                constructed=True,
                                            ),
                                        ),
                                        Static(name="list_of_data_tag", default_value=b"\xa0"),
                                        BERSize(
                                            name="list_of_data_len",
                                            block_name="list_of_data",
                                            fuzzable=False,
                                        ),
                                        Block(
                                            name="list_of_data",
                                            children=(
                                                Group(
                                                    name="malformed_element_tags",
                                                    values=[
                                                        b"\xa2\x80\x00\x00",  # Structure [2] indefinite length
                                                        b"\xa2\xff\xff",  # Structure [2] over-long length
                                                        b"\x85\x09\x00\xff\xff\xff\xff\xff\xff\xff\xff",  # 9-octet integer
                                                        b"\xa1\x80",  # Array [1] indefinite length
                                                        b"\x8a\xff"
                                                        + b"A" * 8,  # over-declared visible-string
                                                        b"\xa2\x03\xa2\x03\xa2\x03",  # runaway nested structures
                                                    ],
                                                ),
                                                SmartBytes(
                                                    name="transferset_tail",
                                                    size=16,
                                                    max_len=512,
                                                    fuzzable=True,
                                                ),
                                            ),
                                        ),
                                    ),
                                ),
                            ),
                        ),
                    ),
                ),
            ),
        )
        _ = write_prologue  # codec.build_write_request exercised for reuse parity

        # ---- 5. MMS invoke-id boundary on a TASE.2 confirmed request ----
        content = _ber_content(read_pdu)
        inv_len = content[1]
        service_bytes = content[2 + inv_len :]  # ConfirmedServiceRequest (Read)
        invokeid_req = Request(
            name="TASE2_InvokeID_Boundary",
            children=(
                _tpkt_header(),
                _osi_rest(
                    (
                        Static(name="confirmed_req_tag", default_value=b"\xa0"),
                        BERSize(name="confirmed_req_len", block_name="cr_content", fuzzable=False),
                        Block(
                            name="cr_content",
                            children=(
                                Group(
                                    name="invoke_id",
                                    values=[
                                        encode_ber_integer(0),  # 02 01 00
                                        encode_ber_integer(0x7FFFFFFF),  # 02 04 7f ff ff ff
                                        b"\x02\x05\x00\xff\xff\xff\xff",  # 0xFFFFFFFF (unsigned, leading 0)
                                    ],
                                ),
                                Static(name="tase2_read_service", default_value=service_bytes),
                            ),
                        ),
                    ),
                ),
            ),
        )

        # ---- 6. Bilateral Table access with malformed AA-specific/domain ref ----
        biltable_req = Request(
            name="TASE2_BilateralTable_Malformed",
            children=(
                _tpkt_header(),
                _osi_rest(
                    (
                        Static(name="read_cr_tag", default_value=b"\xa0"),
                        BERSize(name="read_cr_len", block_name="read_cr", fuzzable=False),
                        Block(
                            name="read_cr",
                            children=(
                                Static(name="read_invoke_id", default_value=b"\x02\x01\x03"),
                                Static(name="read_service_tag", default_value=b"\xa4"),
                                BERSize(
                                    name="read_service_len",
                                    block_name="read_service",
                                    fuzzable=False,
                                ),
                                Block(
                                    name="read_service",
                                    children=(
                                        Group(
                                            name="bad_object_name",
                                            values=[
                                                # domainSpecific [1] with a domainId length that overruns
                                                b"\xa1\x19\xa0\x17\xa0\x15\x1a\xff" + b"ICC",
                                                # aa-specific [2] name with truncated content
                                                b"\xa2\x7f",
                                                # domainSpecific with empty domainId then long itemId
                                                b"\xa1\x10\xa0\x0e\xa0\x0c\x1a\x00\x1a\x81\xff"
                                                + b"BLT",
                                                # vmd-specific [0] name declaring huge length
                                                b"\xa0\x82\x04\x00"
                                                + self._blt_id().encode("ascii"),
                                                # nested domainSpecific recursion
                                                b"\xa1\x06\xa1\x04\xa1\x02\xa1\x00",
                                            ],
                                        ),
                                        SmartBytes(
                                            name="biltable_tail",
                                            size=12,
                                            max_len=256,
                                            fuzzable=True,
                                        ),
                                    ),
                                ),
                            ),
                        ),
                    ),
                ),
            ),
        )

        # ---- 7. MMS confirmed-service-request tag boundary (valid + reserved) ----
        service_boundary_req = Request(
            name="TASE2_MMS_Service_Boundary",
            children=(
                _tpkt_header(),
                _osi_rest(
                    (
                        Static(name="cr_tag", default_value=b"\xa0"),
                        BERSize(name="cr_len", block_name="cr_content", fuzzable=False),
                        Block(
                            name="cr_content",
                            children=(
                                Static(name="cr_invoke", default_value=b"\x02\x01\x01"),
                                Group(
                                    name="service_tag",
                                    values=[
                                        b"\xa1",  # [1] GetNameList (valid)
                                        b"\xa4",  # [4] Read (valid)
                                        b"\xa5",  # [5] Write (valid)
                                        b"\xa7",  # [7] GetVariableAccessAttributes (valid)
                                        b"\x82",  # [2] Identify primitive (valid)
                                        b"\xbf",  # long-form/reserved high tag lead octet
                                        b"\xa3",  # [3] Rename (rarely implemented)
                                        b"\xbe",  # reserved constructed context tag
                                        b"\xff",  # illegal tag
                                    ],
                                ),
                                SmartBytes(name="service_body", size=8, max_len=256, fuzzable=True),
                            ),
                        ),
                    ),
                ),
            ),
        )

        # ---- Strict 1:1 gating: one advertised request == one connected node ----
        if self.is_request_enabled("TASE2_Baseline"):
            self.session.connect(baseline_req)
        if self.is_request_enabled("TASE2_BER_Length_Attack"):
            self.session.connect(ber_length_req)
        if self.is_request_enabled("TASE2_ObjectName_Overflow"):
            self.session.connect(objname_req)
        if self.is_request_enabled("TASE2_TransferSet_Malformed"):
            self.session.connect(transferset_req)
        if self.is_request_enabled("TASE2_InvokeID_Boundary"):
            self.session.connect(invokeid_req)
        if self.is_request_enabled("TASE2_BilateralTable_Malformed"):
            self.session.connect(biltable_req)
        if self.is_request_enabled("TASE2_MMS_Service_Boundary"):
            self.session.connect(service_boundary_req)
