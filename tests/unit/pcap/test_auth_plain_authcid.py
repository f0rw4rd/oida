"""RFC 4616 section 2: PLAIN is ``[authzid] NUL authcid NUL passwd``.

The login name is the authcid. ``_decode_auth_plain`` returned the authzid
whenever one was present, so IMAP/SMTP/POP3 recorded the identity to act as
instead of the account being authenticated.
"""

import base64

import pytest

from oida.pcap.pyshark_base import PySharkListenerBase

pytestmark = [pytest.mark.unit]


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


@pytest.mark.parametrize(
    "raw, expected",
    [
        (b"admin\x00user\x00pass", ("user", "pass")),
        (b"\x00user\x00pass", ("user", "pass")),
        (b"user\x00pass", ("user", "pass")),
        (b"\x00user\x00", ("user", "")),
    ],
)
def test_decode_auth_plain_returns_authcid(raw, expected):
    assert PySharkListenerBase._decode_auth_plain(_b64(raw)) == expected


def test_decode_auth_plain_garbage():
    assert PySharkListenerBase._decode_auth_plain("") == ("", "")
    assert PySharkListenerBase._decode_auth_plain("!!!not base64") == ("", "")


def test_decode_auth_plain_empty_authcid_falls_back_to_authzid():
    # tests/fixtures/pcap/smtp/bruteshark_smtp_auth_plain.pcap sends this blob
    assert PySharkListenerBase._decode_auth_plain("dXNlcm5hbWUAAHBhc3N3b3Jk") == (
        "username",
        "password",
    )
