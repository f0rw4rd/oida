#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
S7CommPlus detection and identification probe (dependency-free).

One fresh TCP/COTP connection to port 102 (TSAP 0100 -> 0200), then the two
constant frames every S7-1200/1500 answers before authentication:

1. InitSSL request  (S7CommPlus function 0xF0)
2. CreateObject / NullServerSession request (function 0x04CA)

The CreateObject response identifies the PLC (module/order code, firmware,
SessionKey family, session challenge) even when the controller later refuses
the session, which is the case on modern firmware with PUT/GET disabled.

Classification rule: the first byte of the first S7 payload the peer sends
after the InitSSL request. 0x72 = S7CommPlus, 0x32 = classic S7comm, nothing
(classic PLCs ignore/malform a 0x72 InitSSL) = classic.

Wire layout references: gijzelaerr/s7commplus (MIT), connection.py
_init_ssl() / _create_session(); frame builders reproduced with a stdlib-only
subset (no third-party dependency) so detection works without the s7 extra.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import Optional

from oida.utils.ics_logger import get_module_logger

logger = get_module_logger(__name__)

# ---------------------------------------------------------------------------
# Wire constants
# ---------------------------------------------------------------------------

S7PLUS_PROTOCOL_ID = 0x72
S7CLASSIC_PROTOCOL_ID = 0x32

S7PLUS_TSAP_LOCAL = 0x0600
S7PLUS_TSAP_REMOTE = b"SIMATIC-ROOT-HMI"  # S7CommPlus routers TSAPs to the CPU

# CreateObject attribute ids we parse from the response (observed on real
# S7-1200 FW 4.1 and the s7commplus emulator).
ATTR_OBJECT_VARIABLE_TYPE_NAME = 233  # SessionKey fingerprint / family id (WString)
ATTR_SERVER_SESSION_REQUEST = 303  # 20-byte session challenge (USINT array)
ATTR_SERVER_SESSION_VERSION = 306  # negotiated ServerSessionVersion (struct)
ATTR_FIRMWARE = 301  # module firmware id ("OMSP.REL.7070.14")
# Module/order string ("1;6ES7 214-...;V4.1") arrives as member key 319
# inside the attr 306 ServerSessionVersion struct, not as an attribute.
MEMBER_MODULE_STRING = 319

# SessionKey family id -> name. Public mapping documented by the HarpoS7
# project (which the s7commplus library's session_auth module derives from):
# 00 = S7-1500 CPUs, 01 = S7-1200 CPUs, 03 = virtual PLCs (PLCSIM).
SESSION_KEY_FAMILIES = {
    0x00: "S7-1500",
    0x01: "S7-1200",
    0x03: "PLCSIM/VPLC",
}

# DataType codes (s7commplus protocol.py DataType)
DT_NULL = 0x00
DT_BOOL = 0x01
DT_USINT = 0x02
DT_UINT = 0x03
DT_UDINT = 0x04
DT_ULINT = 0x05
DT_SINT = 0x06
DT_INT = 0x07
DT_DINT = 0x08
DT_LINT = 0x09
DT_BYTE = 0x0A
DT_WORD = 0x0B
DT_DWORD = 0x0C
DT_LWORD = 0x0D
DT_REAL = 0x0E
DT_LREAL = 0x0F
DT_TIMESTAMP = 0x10
DT_TIMESPAN = 0x11
DT_RID = 0x12
DT_AID = 0x13
DT_BLOB = 0x14
DT_WSTRING = 0x15
DT_STRUCT = 0x17
DT_S7STRING = 0x19

# Fixed-size scalar datatypes (library codec _pvalue_element_size).
_FIXED_SIZE = {
    DT_BOOL: 1,
    DT_USINT: 1,
    DT_BYTE: 1,
    DT_SINT: 1,
    DT_UINT: 2,
    DT_WORD: 2,
    DT_INT: 2,
    DT_DWORD: 4,
    DT_REAL: 4,
    DT_RID: 4,
    DT_LREAL: 8,
    DT_TIMESTAMP: 8,
    DT_LWORD: 8,
}

# Element ids of the PObject tree.
ELEMENT_ATTRIBUTE = 0xA3
ELEMENT_START_OF_OBJECT = 0xA1
ELEMENT_TERMINATING_OBJECT = 0xA2


def _wrap_dt(payload: bytes) -> bytes:
    """Wrap an S7 frame in TPKT + COTP DT (class 0, EOT)."""
    return struct.pack(">BBH", 3, 0, len(payload) + 7) + bytes([0x02, 0xF0, 0x80]) + payload


def _build_cotp_cr(calling_tsap: int, called_tsap, src_ref: int = 0x0100) -> bytes:
    """COTP Connection Request; called_tsap is int (2-byte) or bytes (name)."""
    params = struct.pack(">BBH", 0xC1, 2, calling_tsap)
    if isinstance(called_tsap, bytes):
        params += struct.pack(">BB", 0xC2, len(called_tsap)) + called_tsap
    else:
        params += struct.pack(">BBH", 0xC2, 2, called_tsap)
    params += struct.pack(">BBB", 0xC0, 1, 0x0A)  # TPDU size 1024
    header = struct.pack(">BBHHB", 0, 0xE0, 0x0000, src_ref, 0x00)
    li = 6 + len(params)
    pdu = bytes([li]) + header[1:] + params
    return struct.pack(">BBH", 3, 0, len(pdu) + 4) + pdu


def _build_init_ssl_frame(seq: int = 0) -> bytes:
    """Constant InitSSL request (function 0x05B3), V1 framing."""
    request = struct.pack(
        ">BHHHHIB",
        0x31,  # Opcode.REQUEST
        0x0000,
        0x05B3,  # FunctionCode.INIT_SSL
        0x0000,
        seq,
        0x00000000,  # no session yet
        0x30,  # transport flags
    )
    request += struct.pack(">I", 0)  # padding
    frame = struct.pack(">BBH", S7PLUS_PROTOCOL_ID, 1, len(request)) + request
    frame += struct.pack(">BBH", S7PLUS_PROTOCOL_ID, 1, 0x0000)
    return frame


def _build_create_object_frame(seq: int = 0) -> bytes:
    """Constant CreateObject (NullServerSession) request, function 0x04CA.

    Byte-for-byte match of gijzelaerr/s7commplus's frame (connection.py
    _create_session), which carries a full TIA-Portal-style attribute set:
    V1-initial S7-1200 firmware only returns ServerSessionVersion when the
    client introduces itself with the full set (upstream GH-712). A
    hand-derived subset was found to be rejected by real firmware
    (connection reset after InitSSL), so the exact wire bytes are embedded.
    """
    # fmt: off
    frame = bytes.fromhex(
        # S7CommPlus header: 0x72, V1, length 0x00B0
        "72 01 00 b0"
        # Opcode.REQUEST, reserved, CreateObject(0x04CA), reserved,
        # seq 1, session 288 (OBJECT_NULL_SERVER_SESSION), flags 0x36
        "31 00 00 04 ca 00 00 00 01 00 00 01 20 36"
        # RequestId 285 (ServerSessionContainer), RequestValue UDInt 0,
        # padding
        "00 00 01 1d 00 04 00 00 00 00 00"
        # StartOfObject, RelationId 211 (GetNewRIDOnServer), ClassId VLQ(0x1f)=31? no:
        # relation id is UDInt 211 = 0xd3 VLQ-encoded, then 2 zero bytes
        "a1 00 00 00 d3 82 1f 00 00"
        # attr 233 (ObjectVariableTypeName) WString "s7commplus"
        "a3 81 69 00 15 0a 73 37 63 6f 6d 6d 70 6c 75 73"
        # attr 289 WString "1:::6.0::s7commplus"
        "a3 82 21 00 15 13 31 3a 3a 3a 36 2e 30 3a 3a 73 37 63 6f 6d 6d 70 6c 75 73"
        # attr 296 WString "s7commplus"
        "a3 82 28 00 15 0a 73 37 63 6f 6d 6d 70 6c 75 73"
        # attr 297 WString ""
        "a3 82 29 00 15 00"
        # attr 298 WString "s7commplus"
        "a3 82 2a 00 15 0a 73 37 63 6f 6d 6d 70 6c 75 73"
        # attr 299 UDInt 1
        "a3 82 2b 00 04 01"
        # attr 300 (ServerSessionClientRID) UDInt VLQ(0x01c3c9)=
        "a3 82 2c 00 12 80 c3 c9 01"
        # attr 297-ish trailing WString "" (library emits it verbatim)
        "a3 82 2d 00 15 00"
        # Second object: StartOfObject RelationId 383(0x17f),
        # attr 233 WString "SubscriptionContainer"
        "a1 00 00 00 d3 81 7f 00 00 a3 81 69 00 15 15 53 75 62 73 63 72 69 70"
        "74 69 6f 6e 43 6f 6e 74 61 69 6e 65 72"
        # TerminatingObject x2, trailing zeros
        "a2 a2 00 00 00 00"
        # Frame trailer
        "72 01 00 00"
    )
    # fmt: on
    return frame


# ---------------------------------------------------------------------------
# Response parsing
# ---------------------------------------------------------------------------


def _vlq_decode(data: bytes, offset: int, width: int = 5) -> tuple[int, int]:
    """Decode a VLQ integer; returns (value, bytes_consumed)."""
    value = 0
    consumed = 0
    for _ in range(width):
        if offset + consumed >= len(data):
            raise ValueError("truncated VLQ")
        byte = data[offset + consumed]
        value = (value << 7) | (byte & 0x7F)
        consumed += 1
        if not byte & 0x80:
            return value, consumed
    raise ValueError("overlong VLQ")


# Hostile responses can nest structs arbitrarily deep; cap the recursion so a
# crafted CreateObject reply raises ValueError (tolerated) not RecursionError.
_MAX_SKIP_DEPTH = 32


def _skip_pvalue(data: bytes, offset: int, flags: int, datatype: int, depth: int = 0) -> int:
    """Skip one PValue (flags+datatype already consumed); return end offset.

    Mirrors decode_pvalue_to_bytes in the s7commplus codec: sparse arrays
    (flags & 0x10) lead with a VLQ element count; scalars follow the type's
    wire form (VLQ ints, fixed-size numerics, VLQ-length WString/BLOB).
    Raises ValueError on hostile shapes (nesting past _MAX_SKIP_DEPTH, element
    counts larger than the remaining bytes, zero-width elements).
    """
    if depth > _MAX_SKIP_DEPTH:
        raise ValueError("pvalue nesting too deep")
    if flags & 0x10:
        count, consumed = _vlq_decode(data, offset)
        end = offset + consumed
        elem = _FIXED_SIZE.get(datatype, 0)
        if elem:
            return end + count * elem
        # Every element is at least one byte on the wire except DT_NULL, which
        # is zero-width: a huge count of those would spin without consuming.
        if count > len(data) - end:
            raise ValueError("array element count exceeds remaining bytes")
        for _ in range(count):
            nxt = _skip_pvalue(data, end, 0, datatype, depth + 1)
            if nxt <= end:
                raise ValueError("zero-width array element")
            end = nxt
        return end
    if datatype in _FIXED_SIZE:
        return offset + _FIXED_SIZE[datatype]
    if datatype in (DT_UDINT, DT_DINT, DT_ULINT, DT_LINT, DT_AID, DT_TIMESPAN):
        _, consumed = _vlq_decode(data, offset, width=9)
        return offset + consumed
    if datatype in (DT_WSTRING, DT_BLOB, DT_S7STRING):
        length, consumed = _vlq_decode(data, offset)
        return offset + consumed + length
    if datatype == DT_NULL:
        return offset
    if datatype == DT_STRUCT:
        return _skip_struct(data, offset, depth + 1)
    raise ValueError(f"unsupported datatype 0x{datatype:02x}")


def _skip_struct(data: bytes, offset: int, depth: int = 0) -> int:
    """Skip a struct value (struct id already consumed); return end offset.

    Mirrors the s7commplus codec: fixed UInt32 struct id, then either a packed
    blob (ids 0x90xxxxxx / 0x02xxxxxx: UInt64 timestamp, VLQ flags, VLQ count,
    optional second count, raw bytes) or normal members as [VLQ key][PValue]
    terminated by key 0.
    """
    if depth > _MAX_SKIP_DEPTH:
        raise ValueError("struct nesting too deep")
    end = offset + 4
    struct_id = int.from_bytes(data[offset : offset + 4], "big")
    if 0x90000000 < struct_id < 0x9FFFFFFF or 0x02000000 < struct_id < 0x02FFFFFF:
        end += 8  # PackedStructInterfaceTimestamp
        transport_flags, c = _vlq_decode(data, end)
        end += c
        count, c = _vlq_decode(data, end)
        end += c
        if transport_flags & 0x400:
            count, c = _vlq_decode(data, end)
            end += c
        return end + count
    key, c = _vlq_decode(data, end)
    end += c
    while key > 0:
        if end + 2 > len(data):
            raise ValueError("truncated struct member")
        flags, datatype = data[end], data[end + 1]
        end = _skip_pvalue(data, end + 2, flags, datatype, depth + 1)
        key, c = _vlq_decode(data, end)
        end += c
    return end


@dataclass
class S7PlusIdentification:
    """Attributes parsed from a CreateObject response."""

    protocol_version: Optional[int] = None
    key_fingerprint: Optional[str] = None  # full "FF:HHHH..." or family-only "01"
    session_challenge: Optional[bytes] = None
    module_string: Optional[str] = None  # attr 319, e.g. "1;6ES7 214-...;V4.1"
    firmware: Optional[str] = None  # attr 25, e.g. "OMSP.REL.7070.14"
    session_id: Optional[int] = None
    order_code: Optional[str] = None
    device_name: Optional[str] = None
    extras: dict = field(default_factory=dict)

    @property
    def key_family(self) -> Optional[int]:
        """Family byte of the SessionKey id: '01:...' -> 1, '01' -> 1."""
        if not self.key_fingerprint:
            return None
        prefix = self.key_fingerprint.split(":", 1)[0]
        try:
            return int(prefix, 16)
        except ValueError:
            return None

    @property
    def family_only_key_id(self) -> bool:
        """True when the PLC advertised only a SessionKey family, not a full key."""
        fp = self.key_fingerprint
        return bool(fp) and fp is not None and ":" not in fp

    def to_dict(self) -> dict:
        out = {
            "module_string": self.module_string,
            "firmware": self.firmware,
            "order_code": self.order_code,
            "device_name": self.device_name,
            "key_family": self.key_family,
            "key_family_name": SESSION_KEY_FAMILIES.get(self.key_family)
            if self.key_family is not None
            else None,
            "key_fingerprint": self.key_fingerprint,
            "family_only_key_id": self.family_only_key_id,
            "session_challenge_present": self.session_challenge is not None,
            "protocol_version": self.protocol_version,
        }
        return {k: v for k, v in out.items() if v is not None and v is not False}


def parse_create_object_response(payload: bytes) -> S7PlusIdentification:
    """Parse identification attributes out of a CreateObject response payload.

    ``payload`` starts right after the S7CommPlus frame header (0x72 ...) and
    after the 10-byte response header (opcode/reserved/function/.../flags).
    Tolerant by design: unknown elements are skipped, truncation ends parsing.
    """
    ident = S7PlusIdentification()
    offset = 0
    n = len(payload)
    while offset < n:
        tag = payload[offset]
        if tag == ELEMENT_ATTRIBUTE:
            offset += 1
            try:
                attr_id, consumed = _vlq_decode(payload, offset)
            except ValueError:
                break
            offset += consumed
            if offset + 2 > n:
                break
            flags = payload[offset]
            datatype = payload[offset + 1]
            value_at = offset + 2
            try:
                if attr_id == ATTR_OBJECT_VARIABLE_TYPE_NAME and datatype == DT_WSTRING:
                    length, c = _vlq_decode(payload, value_at)
                    raw = bytes(payload[value_at + c : value_at + c + length])
                    text = raw.decode("utf-8", errors="replace")
                    # Full fingerprints are "FF:HHHHHHHHHHHHHHHH" (19 chars);
                    # family-only ids are 2-char hex.
                    if len(text) == 19 and text[2] == ":":
                        ident.key_fingerprint = text
                    elif len(text) == 2:
                        ident.key_fingerprint = text
                    offset = value_at + c + length
                elif attr_id == ATTR_SERVER_SESSION_REQUEST and flags & 0x10:
                    count, c = _vlq_decode(payload, value_at)
                    ident.session_challenge = bytes(payload[value_at + c : value_at + c + count])
                    offset = value_at + c + count
                elif attr_id == ATTR_SERVER_SESSION_VERSION and datatype == DT_STRUCT:
                    offset = _scan_session_version_struct(payload, value_at, ident)
                elif attr_id == ATTR_FIRMWARE and datatype == DT_WSTRING:
                    length, c = _vlq_decode(payload, value_at)
                    raw = bytes(payload[value_at + c : value_at + c + length])
                    ident.firmware = raw.decode("utf-8", errors="replace")
                    offset = value_at + c + length
                else:
                    offset = _skip_pvalue(payload, value_at, flags, datatype)
            except (ValueError, IndexError):
                break
        elif tag == ELEMENT_START_OF_OBJECT:
            # Skip the object header (RelationId/ClassId/ClassFlags/AttributeId
            # VLQs) and keep scanning: identification attrs live inside the
            # object tree, after StartOfObject.
            offset += 1
            for _ in range(4):
                try:
                    _, consumed = _vlq_decode(payload, offset)
                except ValueError:
                    break
                offset += consumed
        elif tag == ELEMENT_TERMINATING_OBJECT:
            break
        else:
            offset += 1
    _enrich(ident)
    return ident


def _scan_session_version_struct(payload: bytes, offset: int, ident: S7PlusIdentification) -> int:
    """Walk the attr 306 ServerSessionVersion struct, keep the end offset.

    Member values hold the negotiated version ints; member 319 carries the
    module/order-code string ("1;6ES7 214-...;V4.1"). Skips the packed-blob
    form (no members on the wire).
    """
    end = offset + 4  # fixed UInt32 struct id
    struct_id = int.from_bytes(payload[offset : offset + 4], "big")
    if 0x90000000 < struct_id < 0x9FFFFFFF or 0x02000000 < struct_id < 0x02FFFFFF:
        return _skip_struct(payload, offset)
    key, c = _vlq_decode(payload, end)
    end += c
    while key > 0:
        if end + 2 > len(payload):
            raise ValueError("truncated struct member")
        flags, datatype = payload[end], payload[end + 1]
        if key == MEMBER_MODULE_STRING and datatype == DT_WSTRING and not flags & 0x10:
            length, c = _vlq_decode(payload, end + 2)
            raw = bytes(payload[end + 2 + c : end + 2 + c + length])
            ident.module_string = raw.decode("utf-8", errors="replace")
            end += 2 + c + length
        else:
            end = _skip_pvalue(payload, end + 2, flags, datatype, 1)
        key, c = _vlq_decode(payload, end)
        end += c
    return end


def _enrich(ident: S7PlusIdentification) -> None:
    """Derive order code / device name from the module string."""
    if not ident.module_string:
        return
    parts = ident.module_string.split(";")
    for part in parts:
        part = part.strip()
        if part.startswith("6ES7") or part.startswith("6GK"):
            ident.order_code = part
            from oida.protocols.snap7.device_lookup import lookup_device_name

            name = lookup_device_name(part)
            if name:
                ident.device_name = name
            break


@dataclass
class S7PlusProbeResult:
    """Outcome of one probe round-trip."""

    engine: str  # "s7plus" | "classic" | "unknown"
    identification: Optional[S7PlusIdentification] = None
    detail: Optional[str] = None  # failure detail when engine == "unknown"


def probe_s7plus(
    host: str,
    port: int = 102,
    timeout: float = 3.0,
) -> S7PlusProbeResult:
    """Probe one host for S7CommPlus. Read-only: sends only the constant
    InitSSL + CreateObject requests; no session, no legitimation, no writes.

    Returns engine="s7plus" with parsed identification when the peer speaks
    S7CommPlus, engine="classic" for a 0x32 answer or silence, and
    engine="unknown" for transport-level failures.
    """
    sock: Optional[socket.socket] = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))

        sock.sendall(_build_cotp_cr(S7PLUS_TSAP_LOCAL, S7PLUS_TSAP_REMOTE))
        cc = _recv_tpkt(sock)
        # CC frame: TPKT(4) + LI(1) + CC type 0xD0 at offset 5
        if cc is None or len(cc) < 6 or cc[5] != 0xD0:
            return S7PlusProbeResult("unknown", detail="no COTP connection confirm")

        # InitSSL: classify by the first byte of whatever comes back.
        # S7 frames travel inside COTP DT frames (TPKT + 02 F0 80 + frame).
        sock.sendall(_wrap_dt(_build_init_ssl_frame(0)))
        first = _recv_s7_payload(sock)
        if first is None or not first:
            return S7PlusProbeResult("classic", detail="no answer to InitSSL")
        if first[0] == S7CLASSIC_PROTOCOL_ID:
            return S7PlusProbeResult("classic", detail="classic S7comm reply")
        if first[0] != S7PLUS_PROTOCOL_ID:
            return S7PlusProbeResult("unknown", detail=f"unexpected protocol id 0x{first[0]:02x}")

        # CreateObject: identification even when the session will be refused.
        sock.sendall(_wrap_dt(_build_create_object_frame(1)))
        resp = _recv_s7_payload(sock)
        if resp is None or not resp:
            return S7PlusProbeResult(
                "s7plus", identification=None, detail="CreateObject not answered"
            )

        ident = _parse_frame(resp)
        return S7PlusProbeResult("s7plus", identification=ident)
    except socket.timeout:
        return S7PlusProbeResult("unknown", detail="timeout")
    except ConnectionResetError:
        # Locked modern PLCs reset right after CreateObject; if InitSSL already
        # answered 0x72 the peer is S7CommPlus regardless.
        return S7PlusProbeResult(
            "s7plus", identification=None, detail="connection reset after probe"
        )
    except OSError as exc:
        return S7PlusProbeResult("unknown", detail=str(exc))
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError as exc:
                # Best-effort teardown; the probe verdict is already decided.
                logger.debug("S7+ probe socket close failed: %s", exc)


def _recv_tpkt(sock: socket.socket) -> Optional[bytes]:
    """Receive exactly one TPKT frame; None on EOF."""
    header = _recv_exact(sock, 4)
    if header is None:
        return None
    length = struct.unpack(">H", header[2:4])[0]
    body = _recv_exact(sock, length - 4)
    if body is None:
        return header
    return header + body


def _recv_s7_payload(sock: socket.socket) -> Optional[bytes]:
    """Receive one TPKT frame, return its payload after COTP DT header."""
    frame = _recv_tpkt(sock)
    if frame is None:
        return None
    if len(frame) < 8 or frame[4] != 0x02:  # not a DT frame
        return None
    return frame[7:]


def _recv_exact(sock: socket.socket, size: int) -> Optional[bytes]:
    data = bytearray()
    while len(data) < size:
        try:
            chunk = sock.recv(size - len(data))
        except socket.timeout:
            return bytes(data) if data else None
        if not chunk:
            return bytes(data) if data else None
        data += chunk
    return bytes(data)


def _parse_frame(payload: bytes) -> S7PlusIdentification:
    """payload = 0x72-frame body; skip 10-byte response header, then parse attrs."""
    if not payload or payload[0] != S7PLUS_PROTOCOL_ID:
        return S7PlusIdentification()
    # Frame: 0x72, version(1), data_length(2), then response header
    # (opcode 0x32, reserved, function, reserved, seq, session-id(4), flags)
    # = 10 bytes, then return code VLQ + object id count + ids, then the
    # attribute tree. The tree tags (0xa1/0xa3/0xa2) are unambiguous, so scan
    # for the first 0xa1/0xa3 after the 10-byte response header instead of
    # hard-coding an offset (object-id count varies).
    if len(payload) < 16:
        return S7PlusIdentification()
    start = 14
    for i in range(14, min(len(payload) - 1, 14 + 16)):
        if payload[i] in (ELEMENT_START_OF_OBJECT, ELEMENT_ATTRIBUTE):
            start = i
            break
    ident = parse_create_object_response(payload[start:])
    ident.protocol_version = payload[1]
    return ident
