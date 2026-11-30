"""X11 cookie bytes must come from the TCP payload, not tshark's string field.

tshark renders authorization-protocol-data as FT_STRING: a cookie with byte
0x3a shows a literal ':' (the old code stripped it) and a cookie with a NUL
is truncated at the NUL. The fixture holds the same three cookies sent by a
little-endian ('l') and a big-endian ('B') client, from distinct client IPs.
"""

import shutil

import pytest

pyshark = pytest.importorskip("pyshark")

from oida.pcap.x11 import X11PassiveListener  # noqa: E402

pytestmark = pytest.mark.skipif(not shutil.which("tshark"), reason="tshark not available")

FIXTURE = "tests/fixtures/pcap/x11/oida_x11_cookie_bytes.pcap"
COOKIES = [
    "a1b2c3d4e5f60718293a4b5c6d7e8f90",  # contains 0x3a
    "41424300444546474849505152535455",  # contains NUL
    "0102030405060708090a0b0c0d0e0f10",  # plain
]


def _creds():
    listener = X11PassiveListener(interface="lo", timeout=1)
    cap = pyshark.FileCapture(
        FIXTURE, use_ek=True, custom_parameters={"-o": "tcp.desegment_tcp_streams:TRUE"}
    )
    try:
        for pkt in cap:
            listener.process_packet(pkt)
    finally:
        cap.close()
    return listener.get_credentials_summary()


def test_cookies_exact_both_byte_orders():
    got = [c["auth_data"] for c in _creds() if c.get("auth_method") == "MIT-MAGIC-COOKIE-1"]
    # first three packets little-endian, last three big-endian, same cookies
    assert sorted(got) == sorted(COOKIES * 2)
