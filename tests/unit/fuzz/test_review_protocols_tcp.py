"""Regression tests for review findings in fuzz/protocols/tcp.py."""

import pytest

from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.protocols.tcp import TCPFuzzer


@pytest.fixture(scope="module")
def nodes():
    cfg = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=80,
        enumerate=False,
        protocol_options={"raw_socket": "true"},
    )
    f = TCPFuzzer(cfg)
    return {n.name: n.render() for n in f.session.nodes.values() if hasattr(n, "render")}


@pytest.mark.parametrize(
    "name,flags",
    [
        ("TCP_FIN", 0x11),
        ("TCP_Invalid_States", 0x03),
        ("TCP_Urgent_Exploits", 0x20),
    ],
)
def test_flag_requests_render_real_tcp_header(nodes, name, flags):
    b = nodes[name]
    assert len(b) == 20
    assert b[12] >> 4 == 5
    assert b[13] == flags
    assert b[14:16] == b"\xff\xff"


def test_reserved_bit_request_is_full_header(nodes):
    b = nodes["TCP_Reserved_Bit_Test"]
    assert len(b) == 20 and b[12] >> 4 == 5 and b[13] == 0x02


@pytest.mark.parametrize(
    "name,total",
    [
        ("TCP_Auth", 20),
        ("TCP_MD5_Signature", 18),
        ("TCP_QuickStart", 8),
        ("TCP_Alt_Checksum_Data", 6),
        ("TCP_ENO", 4),
    ],
)
def test_fixed_length_option_body_matches_declared_length(nodes, name, total):
    opts = nodes[name][20:]
    assert opts[1] == total
    # The block is EOL-padded to a 32-bit boundary so Data_Offset matches.
    assert len(opts) == total + (-total % 4)
    assert opts[total:] == b"\x00" * (-total % 4)
