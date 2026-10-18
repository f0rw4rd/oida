"""Contract: every fuzzer's rendered bytes fit the transport that will send them.

Ten review rounds missed that the raw-Ethernet fuzzers (GOOSE, PN-DCP,
EtherCAT, PPPoE) handed complete Ethernet frames to an IPPROTO_RAW/IP_HDRINCL
socket, so nothing ever reached the wire. Every line looked right on its own:
the fuzzer only set an enum, the meaning of the enum lived in the connection
factory, and a unit test asserted the wrong enum value. The fix for that then
routed the IPv4 fuzzer over AF_PACKET while 15 of its 16 requests still
rendered bare IP packets.

This test checks the boundary itself, for every registered fuzzer: build it
offline, take the connection object it actually hands boofuzz
(``_create_socket()`` with the production factory; nothing is opened), render
every connected request, and check the bytes against the transport:

* AF_PACKET (``RawSocketConnection`` protocol ``l2``): a complete Ethernet II
  frame, i.e. >= 14 bytes with an EtherType >= 0x0600 at offset 12.
* IP_HDRINCL (``RawSocketConnection`` protocol ``raw``): an IPv4 header,
  version 4 and IHL >= 5 in the first byte (Linux rejects IHL < 5 there).
* Any other transport (TCP, UDP, serial, kernel-built IP): the payload must
  not be an Ethernet frame carrying a known L2 EtherType, which is the shape
  of the original bug.

Pure offline rendering: no sockets are opened, no root needed.
"""

from __future__ import annotations

import logging

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.core.connections.raw_socket import RawSocketConnection
from oida.fuzz.core.connections.tcp import RealConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS

# EtherTypes that only make sense as the payload of an Ethernet frame. A
# non-L2 transport rendering one of these at offset 12 is sending a frame
# through an IP or stream socket. Generic values (0x0800 IPv4, 0x8100 802.1Q,
# 0x86DD IPv6) are left out: they occur by chance inside DNP3 and IEC 104
# payloads, and the IPv4 fuzzer's framed mode is checked by the AF_PACKET rule.
L2_ETHERTYPES = {
    0x8863,  # PPPoE discovery
    0x8864,  # PPPoE session
    0x8892,  # PROFINET
    0x88A4,  # EtherCAT
    0x88B8,  # GOOSE
    0x88B9,  # GSE management
    0x88BA,  # Sampled Values
    0x88CC,  # LLDP
    0x88F7,  # PTP
}

# Requests that deliberately send an invalid IPv4 *version* over IP_HDRINCL.
# Linux passes a bad version through, so these are valid test cases. IHL < 5
# is not exempt: the kernel rejects it with EINVAL (verified on 6.12 in an
# unshare -rn netns), which is why the IPv4 fuzzer only sends its IHL
# underflow request in framed mode.
MALFORMED_IP_VERSION_OK = {
    ("ipv4", "IPv4_Malformed"),
}

# Fuzzers that need options to build at all.
EXTRA_OPTIONS = {
    "mutation": lambda tmp_path: {"seed_files": str(_seed(tmp_path))},
}

# Option variants that change the transport; each gets its own case.
VARIANTS = [(key, {}) for key in sorted(PROTOCOL_FUZZERS)] + [
    ("ipv4", {"include_ethernet": True}),
    ("ipv4", {"include_ethernet": False}),
    ("icmpv6", {"include_ethernet": True}),
]


def _seed(tmp_path):
    path = tmp_path / "seed.bin"
    path.write_bytes(b"\x00\x01\x02\x03seed")
    return path


def _build(key, options, tmp_path):
    cls = PROTOCOL_FUZZERS[key]
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=getattr(cls, "DEFAULT_PORT", 0) or 1,
        protocol_type=ProtocolType.TCP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    if key in EXTRA_OPTIONS:
        config.protocol_options.update(EXTRA_OPTIONS[key](tmp_path))
    config.protocol_options.update(options)
    fuzzer = cls(config=config, connection_factory=MockConnectionFactory())
    # The transport boofuzz would really get: the production factory, or the
    # fuzzer's own _create_socket override. Constructing it opens nothing.
    fuzzer.connection_factory = RealConnectionFactory()
    return fuzzer, fuzzer._create_socket()


def _transport(conn) -> str:
    if isinstance(conn, RawSocketConnection):
        return {"l2": "ethernet", "raw": "ip_hdrincl"}.get(conn.protocol, "kernel_ip")
    return "other"


def _rendered(fuzzer):
    root = fuzzer.session.root.name
    return [(n.name, n.render()) for n in fuzzer.session.nodes.values() if n.name != root]


def _is_ethernet_frame(data: bytes) -> bool:
    return len(data) >= 14 and int.from_bytes(data[12:14], "big") >= 0x0600


@pytest.mark.parametrize(
    ("key", "options"),
    VARIANTS,
    ids=[
        f"{k}{'-' + '-'.join(f'{o}={v}' for o, v in opts.items()) if opts else ''}"
        for k, opts in VARIANTS
    ],
)
def test_rendered_bytes_fit_transport(key, options, tmp_path):
    logging.disable(logging.CRITICAL)
    try:
        fuzzer, conn = _build(key, options, tmp_path)
        requests = _rendered(fuzzer)
    finally:
        logging.disable(logging.NOTSET)
    assert requests, f"{key}: no requests connected"
    transport = _transport(conn)

    bad = []
    for name, data in requests:
        if transport == "ethernet":
            if not _is_ethernet_frame(data):
                bad.append(f"{name}: not an Ethernet frame ({data[:14].hex()})")
        elif transport == "ip_hdrincl":
            if not data or data[0] & 0x0F < 5:
                bad.append(f"{name}: IHL < 5, kernel rejects it ({data[:4].hex()})")
            elif data[0] >> 4 != 4 and (key, name) not in MALFORMED_IP_VERSION_OK:
                bad.append(f"{name}: not an IPv4 header ({data[:4].hex()})")
        elif len(data) >= 14 and int.from_bytes(data[12:14], "big") in L2_ETHERTYPES:
            bad.append(
                f"{name}: Ethernet frame (EtherType {data[12:14].hex()}) on a "
                f"{type(conn).__name__} transport"
            )
    assert not bad, f"{key} ({type(conn).__name__}, {transport}):\n" + "\n".join(bad)


def test_variants_cover_every_registered_fuzzer():
    """A new fuzzer is checked automatically; this guards the parametrization."""
    assert {k for k, _ in VARIANTS} == set(PROTOCOL_FUZZERS)
