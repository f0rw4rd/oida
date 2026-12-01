"""Regression tests for the ICMP fuzzer review findings (rendered bytes)."""

from unittest import mock

import pytest

from oida.fuzz.protocols.icmp import ICMPFuzzer

pytestmark = pytest.mark.core


def _rfc1071(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(int.from_bytes(data[i : i + 2], "big") for i in range(0, len(data), 2))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


@pytest.fixture(scope="module")
def rendered():
    reqs = {}

    class _Session:
        def connect(self, r):
            reqs[r.name] = r

        def __getattr__(self, k):
            return mock.MagicMock()

    f = ICMPFuzzer.__new__(ICMPFuzzer)
    f._session = _Session()
    f.config = mock.MagicMock()
    f.config.get_option = lambda k, d=None: d
    f._enabled_requests = None
    f._disabled_requests = set()
    f._define_protocol()
    return {n: r.render() for n, r in reqs.items()}


CSUM_REQUESTS = [
    "ICMP_Echo_Oversized_Payload",
    "ICMP_Redirect_Spoofing",
    "ICMP_Dest_Unreach_RFC4884_Extensions",
    "ICMP_Time_Exceeded_RFC4884_Extensions",
    "ICMP_Parameter_Problem_RFC4884_Extensions",
    "ICMP_Timestamp_Attacks",
    "ICMP_Extended_Echo_Boundary",
]


@pytest.mark.parametrize("name", CSUM_REQUESTS)
def test_phase3_requests_carry_valid_icmp_checksum(rendered, name):
    b = rendered[name]
    assert int.from_bytes(b[2:4], "big") == _rfc1071(b[:2] + b"\0\0" + b[4:])


RFC4884_REQUESTS = [
    "ICMP_Dest_Unreach_RFC4884_Extensions",
    "ICMP_Time_Exceeded_RFC4884_Extensions",
    "ICMP_Parameter_Problem_RFC4884_Extensions",
    "ICMP_RFC4884_Extension_Overflow",
]


def test_dest_unreach_rfc4884_unused_length_mtu_layout(rendered):
    b = rendered["ICMP_Dest_Unreach_RFC4884_Extensions"]
    assert b[4] == 0  # unused
    assert b[5] == 32  # length in 32-bit words (128-byte padded datagram)
    assert b[6:8] == (1500).to_bytes(2, "big")
    # 8-byte header + 128-byte padded datagram (b[5] words) + 12-byte extension structure
    assert len(b) == 8 + b[5] * 4 + 12 == 148


def test_extension_overflow_header_is_4_bytes_after_checksum(rendered):
    b = rendered["ICMP_RFC4884_Extension_Overflow"]
    assert b[4] == 0  # unused
    assert b[6:8] == (1500).to_bytes(2, "big")
    assert b[8] == 0x45  # embedded IP header begins right after the 8-byte header
    assert len(b) == 8 + 40  # 8-byte header + the 40-byte embedded datagram


def test_time_exceeded_rfc4884_length_at_offset_5(rendered):
    b = rendered["ICMP_Time_Exceeded_RFC4884_Extensions"]
    assert b[4] == 0 and b[5] == 32 and b[6:8] == b"\0\0"
    assert len(b) == 8 + b[5] * 4 + 12 == 148


@pytest.mark.parametrize("name", RFC4884_REQUESTS[:3])
def test_rfc4884_original_datagram_padded_to_length(rendered, name):
    b = rendered[name]
    words = b[5]
    # extension header (version 2) follows the padded original datagram
    assert b[8 + words * 4] >> 4 == 2
    assert len(b) == 8 + words * 4 + 12  # nothing but the extension follows the datagram


@pytest.mark.parametrize("name", ["ICMP_Extended_Echo_Request", "ICMP_Extended_Echo_Boundary"])
def test_extended_echo_request_has_ext_header_and_interface_object(rendered, name):
    b = rendered[name]
    assert b[0] == 0x2A
    ext = b[8:]
    assert ext[0] >> 4 == 2  # RFC 4884 extension header version 2
    obj = ext[4:]
    assert int.from_bytes(obj[0:2], "big") == len(obj)  # declared length matches bytes
    assert obj[2] == 3  # Interface Identification Object
    assert obj[3] == 3  # C-Type 3: identified by address
    assert obj[4:6] == b"\x00\x01" and obj[6] == 4  # AFI IPv4, address length


def test_extended_echo_reply_header_is_8_bytes(rendered):
    assert len(rendered["ICMP_Extended_Echo_Reply"]) == 8
