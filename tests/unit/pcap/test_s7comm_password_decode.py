"""Unit tests for the S7comm Userdata Security password decode (#97).

The pcap integration test only runs where tshark is installed; these drive
``decode_s7_password`` and ``_extract_userdata_password`` directly with a
fake layer, so the decode is covered in every lane.
"""

import pytest

from oida.pcap.s7comm import S7commPassiveListener, decode_s7_password


class _Layer:
    """Minimal stand-in for a pyshark layer (attribute access only)."""

    def __init__(self, **fields):
        for k, v in fields.items():
            setattr(self, k, v)


def _encode(plain: str) -> bytes:
    """snap7's EncodeS7Password, written independently as the oracle."""
    pwd = bytearray(plain.ljust(8)[:8].encode("ascii"))
    pwd[0] ^= 0x55
    pwd[1] ^= 0x55
    for c in range(2, 8):
        pwd[c] = pwd[c] ^ 0x55 ^ pwd[c - 2]
    return bytes(pwd)


def test_decodes_known_wire_vector():
    # iti_step7_s300_AuthPassword.pcapng: password "toor" on the wire.
    assert decode_s7_password(bytes.fromhex("213a1b1d6e681b1d")) == "toor"


def test_oracle_matches_wire_vector():
    assert _encode("toor") == bytes.fromhex("213a1b1d6e681b1d")


@pytest.mark.parametrize("plain", ["a", "toor", "Siemens1", "12345678", "P@ss w0r"])
def test_roundtrips_snap7_encoding(plain):
    assert decode_s7_password(_encode(plain)) == plain


@pytest.mark.parametrize("length", [0, 7, 9, 16])
def test_wrong_length_payload_decodes_to_empty(length):
    assert decode_s7_password(bytes(length)) == ""


def _listener():
    return S7commPassiveListener(interface="lo", timeout=1)


def test_request_records_password_and_credential_once():
    listener = _listener()
    layer = _Layer(data_userdata="21:3a:1b:1d:6e:68:1b:1d")
    for _ in range(2):
        details = {}
        listener._extract_userdata_password(
            layer, "request", "10.0.0.5", "10.0.0.10", "t0", details
        )
    assert details["password"] == "toor"
    assert details["password_hash"] == "213a1b1d6e681b1d"
    assert [(c.password, c.client_ip, c.plc_ip) for c in listener.credentials] == [
        ("toor", "10.0.0.5", "10.0.0.10")
    ]


def test_malformed_request_payload_is_ignored():
    listener = _listener()
    details = {}
    listener._extract_userdata_password(
        _Layer(data_userdata="zz:zz"), "request", "10.0.0.5", "10.0.0.10", "t0", details
    )
    assert details == {}
    assert listener.credentials == []


@pytest.mark.parametrize(
    "errcod, verdict",
    [("0x0000", "accepted"), ("0", "accepted"), ("0xd602", "rejected (0xd602)")],
)
def test_response_records_auth_result(errcod, verdict):
    details = {}
    _listener()._extract_userdata_password(
        _Layer(param_errcod=errcod), "response", "10.0.0.5", "10.0.0.10", "t0", details
    )
    assert details == {"auth_result": verdict}
