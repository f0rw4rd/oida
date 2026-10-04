"""Unit tests for the S7CommPlus detection/identification probe (no network)."""

import socket
import struct
from unittest.mock import MagicMock, patch

import pytest

from oida.protocols.snap7.s7plus_probe import (
    S7CLASSIC_PROTOCOL_ID,
    S7PLUS_PROTOCOL_ID,
    S7PlusProbeResult,
    _build_cotp_cr,
    _build_init_ssl_frame,
    _build_create_object_frame,
    _parse_frame,
    _vlq_decode,
    _wrap_dt,
    parse_create_object_response,
    probe_s7plus,
)

# CreateObject response captured from a real S7-1200 FW 4.1 (locked, V3
# SessionKey): module string, firmware, family-only key id, 20-byte challenge.
LIVE_CREATE_OBJECT_RESPONSE = bytes.fromhex(
    "720100b632000004ca0000000136000287238742a100000120821f0000a381690015023031"
    "a3822b00048280808000a3822d0015104f4d53502e52454c2e373037302e3134"
    "a3822f10021425788e23b524f0a5bfe5d6676874a51c40ed6c50"
    "a3823200170000013a823b00048340823c00048300823d00048480c140823e00048480c140"
    "823f00151b313b36455337203231342d31353341343431334320203b56342e31"
    "8240001505323b38323082410003000300a20000000072010000"
)


class TestFrameBuilders:
    def test_init_ssl_frame_is_constant(self):
        frame = _build_init_ssl_frame(0)
        assert frame[0] == S7PLUS_PROTOCOL_ID
        assert frame[1] == 1  # protocol version
        # header 0x72 ver len(2), then opcode(1) reserved(2) function(2)
        assert frame[7:9] == struct.pack(">H", 0x05B3)

    def test_create_object_frame_is_constant(self):
        frame = _build_create_object_frame()
        assert frame[0] == S7PLUS_PROTOCOL_ID
        assert len(frame) == 184  # library-exact 184-byte frame

    def test_wrap_dt_lengths(self):
        payload = b"\x72\x01\x00\x04abcd"
        dt = _wrap_dt(payload)
        assert dt[:4] == b"\x03\x00\x00\x0f"
        assert dt[4:7] == b"\x02\xf0\x80"
        assert dt[7:] == payload

    def test_cotp_cr_with_named_tsap(self):
        cr = _build_cotp_cr(0x0600, b"SIMATIC-ROOT-HMI")
        assert cr[0] == 3  # TPKT version
        # variable part: C1 (calling TSAP), C2 (called TSAP), C0 (tpdu size)
        assert b"SIMATIC-ROOT-HMI" in cr
        assert b"\xc1" in cr and b"\xc2" in cr and b"\xc0" in cr

    def test_cotp_cr_with_int_tsap(self):
        cr_named = _build_cotp_cr(0x0600, b"SIMATIC-ROOT-HMI")
        cr = _build_cotp_cr(0x0100, 0x0200)
        assert b"SIMATIC-ROOT-HMI" not in cr
        assert len(cr) < len(cr_named)  # named TSAP is longer


class TestVlq:
    def test_known_encodings(self):
        # 301 -> two 7-bit groups: 2, 45 (big-endian VLQ)
        assert _vlq_decode(bytes([0x82, 0x2D]), 0) == (301, 2)
        assert _vlq_decode(bytes([0x82, 0x3F]), 0) == (319, 2)
        assert _vlq_decode(bytes([0x01]), 0) == (1, 1)
        assert _vlq_decode(bytes([0x80, 0x01]), 0) == (1, 2)

    def test_truncated_raises(self):
        with pytest.raises(ValueError):
            _vlq_decode(b"\x82", 0)


class TestParseCreateObjectResponse:
    def test_live_response_full_identification(self):
        ident = _parse_frame(LIVE_CREATE_OBJECT_RESPONSE)
        assert ident.module_string == "1;6ES7 214-153A4413C  ;V4.1"
        assert ident.firmware == "OMSP.REL.7070.14"
        assert ident.order_code == "6ES7 214-153A4413C"
        assert ident.key_fingerprint == "01"
        assert ident.key_family == 1
        assert ident.family_only_key_id is True
        assert ident.session_challenge is not None
        assert len(ident.session_challenge) == 20
        assert ident.protocol_version == 1

    def test_module_string_from_struct_member(self):
        # attribute 306 struct containing member 319 (module string)
        payload = bytes.fromhex(
            "a382320017"  # attr 306, flags 0x00, struct
            "0000013a"  # struct id 0x13a (314, normal struct)
            "823b00048340"  # member 315: UDInt VLQ(0x1A0)
            "823c00048300"  # member 316: UDInt 0
            "823d00048480c140"  # member 317: UDInt VLQ(0x18140)
            "823e00048480c140"  # member 318
            "823f00151b"  # member 319: WString len 27
            "313b36455337203231342d3135303043302f4c4f31203b56342e31"
            "8240001505323b383230"  # member 320: WString "2;820"
            "00"  # key 0 terminator
        )
        ident = parse_create_object_response(payload)
        assert ident.module_string == "1;6ES7 214-1500C0/LO1 ;V4.1"
        assert ident.order_code == "6ES7 214-1500C0/LO1"

    def test_session_challenge_attr(self):
        payload = bytes.fromhex(
            "a3822f1002"  # attr 303, flags 0x10 (array)
            "03414243"  # count 3, bytes ABC
        )
        ident = parse_create_object_response(payload)
        assert ident.session_challenge == b"ABC"

    def test_firmware_attr(self):
        payload = bytes.fromhex(
            "a3822d001510"  # attr 301, WString
            "4f4d53502e52454c2e373037302e3134"  # OMSP.REL.7070.14
        )
        ident = parse_create_object_response(payload)
        assert ident.firmware == "OMSP.REL.7070.14"

    def test_full_fingerprint_key_id(self):
        payload = bytes.fromhex(
            "a38169001513"  # attr 233, WString
            "303a3132623865623733633462313435"  # "0:12b8eb73c4b145"
        )
        ident = parse_create_object_response(payload)
        # 16 chars with colon -> not 19 -> ignored (family ids are 2 chars)
        assert ident.key_fingerprint is None

    def test_truncated_payload_is_tolerant(self):
        ident = parse_create_object_response(LIVE_CREATE_OBJECT_RESPONSE[:30])
        # No crash; whatever parsed before truncation stands.
        assert isinstance(ident, type(parse_create_object_response(b"")))

    def test_start_of_object_is_skipped(self):
        # StartOfObject header then attr 301 firmware
        payload = bytes.fromhex(
            "a1000000d3821f0000"  # StartOfObject + 4 VLQs
            "a3822d0015104f4d53502e52454c2e373037302e3134"
        )
        ident = parse_create_object_response(payload)
        assert ident.firmware == "OMSP.REL.7070.14"

    def test_terminating_object_stops_parsing(self):
        # firmware attr, then a TerminatingObject, then a decoy attr that must
        # not be parsed
        decoy = bytes.fromhex("a3822d001503414243")
        payload = (
            bytes.fromhex("a3822d0015104f4d53502e52454c2e373037302e3134") + bytes([0xA2]) + decoy
        )
        ident = parse_create_object_response(payload)
        assert ident.firmware == "OMSP.REL.7070.14"


class TestParseFrame:
    def test_wrong_protocol_id_returns_empty(self):
        ident = _parse_frame(bytes([S7CLASSIC_PROTOCOL_ID]) + b"\x00" * 20)
        assert ident.module_string is None

    def test_short_payload_returns_empty(self):
        ident = _parse_frame(bytes([S7PLUS_PROTOCOL_ID, 1, 0, 4]) + b"abcd")
        assert ident.module_string is None


class TestProbeClassification:
    """probe_s7plus against a scripted socket pair (no network)."""

    @staticmethod
    def _scripted_socket(recv_script):
        """Socket mock whose recv() serves concatenated canned bytes left-to-right."""
        sock = MagicMock(spec=socket.socket)
        stream = bytearray(b"".join(recv_script))
        state = {"pos": 0}

        def recv(size):
            if state["pos"] >= len(stream):
                return b""
            chunk = bytes(stream[state["pos"] : state["pos"] + size])
            state["pos"] += len(chunk)
            return chunk

        sock.recv.side_effect = recv
        return sock

    @staticmethod
    def _tpkt(payload: bytes) -> bytes:
        return struct.pack(">BBH", 3, 0, len(payload) + 4) + payload

    def test_s7plus_flow(self):
        cc = self._tpkt(b"\x0e\xd0\x00\x00\x00\x00\x80\x01\x0a")  # LI 14, CC type 0xD0
        s7_resp = _wrap_dt(LIVE_CREATE_OBJECT_RESPONSE)
        sock = self._scripted_socket([cc, s7_resp, s7_resp])
        with patch("oida.protocols.snap7.s7plus_probe.socket.socket", return_value=sock):
            result = probe_s7plus("plc.test")
        assert result.engine == "s7plus"
        assert result.identification is not None
        assert result.identification.firmware == "OMSP.REL.7070.14"
        # three sends: COTP CR, InitSSL, CreateObject
        assert sock.sendall.call_count == 3

    def test_classic_reply_classifies_classic(self):
        cc = self._tpkt(b"\x0e\xd0\x00\x00\x00\x00\x80\x01\x0a")
        classic = _wrap_dt(bytes([S7CLASSIC_PROTOCOL_ID]) + b"\x01\x00\x00\x00" * 4)
        sock = self._scripted_socket([cc, classic])
        with patch("oida.protocols.snap7.s7plus_probe.socket.socket", return_value=sock):
            result = probe_s7plus("plc.test")
        assert result.engine == "classic"

    def test_no_answer_after_init_ssl_is_classic(self):
        cc = self._tpkt(b"\x0e\xd0\x00\x00\x00\x00\x80\x01\x0a")
        sock = self._scripted_socket([cc])  # recv returns b"" -> EOF
        with patch("oida.protocols.snap7.s7plus_probe.socket.socket", return_value=sock):
            result = probe_s7plus("plc.test")
        assert result.engine == "classic"
        assert result.detail == "no answer to InitSSL"

    def test_reset_after_probe_still_s7plus(self):
        cc = self._tpkt(b"\x0e\xd0\x00\x00\x00\x00\x80\x01\x0a")
        s7_resp = _wrap_dt(LIVE_CREATE_OBJECT_RESPONSE)
        sock = self._scripted_socket([cc, s7_resp])
        sock.recv.side_effect = ConnectionResetError()
        with patch("oida.protocols.snap7.s7plus_probe.socket.socket", return_value=sock):
            result = probe_s7plus("plc.test")
        assert result.engine == "s7plus"
        assert result.detail == "connection reset after probe"

    def test_bad_cc_is_unknown(self):
        sock = self._scripted_socket([b"\x03\x00\x00\x0b\x02\x0e\xe0..."])  # RJ/DR
        with patch("oida.protocols.snap7.s7plus_probe.socket.socket", return_value=sock):
            result = probe_s7plus("plc.test")
        assert result.engine == "unknown"
        assert "COTP" in result.detail

    def test_connect_refused_is_unknown(self):
        sock = MagicMock(spec=socket.socket)
        sock.connect.side_effect = ConnectionRefusedError("[Errno 111]")
        with patch("oida.protocols.snap7.s7plus_probe.socket.socket", return_value=sock):
            result = probe_s7plus("plc.test")
        assert result.engine == "unknown"
        assert "111" in result.detail


def test_probe_result_dataclass():
    result = S7PlusProbeResult("classic", detail="no answer to InitSSL")
    assert result.engine == "classic"
    assert result.identification is None
